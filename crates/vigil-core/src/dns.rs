//! Pure-Rust DNS wire-format parser, response builder, `SafeSearch` CNAME rewriter,
//! and `HTTPS`/`SVCB` ECH parameter stripper (`unsafe_code = "forbid"`).

use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

use serde::Deserialize;

use crate::policy::{SafeSearchConfig, SafeSearchLevel, normalize_domain};

/// DNS header size in bytes.
pub const DNS_HEADER_LEN: usize = 12;

/// Maximum DNS domain name length in textual representation.
pub const MAX_DOMAIN_LEN: usize = 253;

/// Maximum DNS label length in bytes.
pub const MAX_LABEL_LEN: usize = 63;

/// Maximum raw DNS wire message length accepted by [`DnsMessage::parse`].
pub const MAX_DNS_MESSAGE_LEN: usize = 4096;

/// Maximum question entries accepted in a single DNS message.
pub const MAX_DNS_QUESTIONS: u16 = 16;

/// Maximum resource records accepted per answer, authority, or additional section.
pub const MAX_DNS_RECORDS_PER_SECTION: u16 = 256;

/// Maximum number of compression pointer hops tolerated during parsing.
const MAX_POINTER_HOPS: usize = 16;

/// DNS RR type `A` (IPv4 address).
pub const TYPE_A: u16 = 1;
/// DNS RR type `CNAME` (canonical name).
pub const TYPE_CNAME: u16 = 5;
/// DNS RR type `AAAA` (IPv6 address).
pub const TYPE_AAAA: u16 = 28;
/// DNS RR type `SVCB` (RFC 9460 service binding).
pub const TYPE_SVCB: u16 = 64;
/// DNS RR type `HTTPS` (RFC 9460 HTTPS service binding).
pub const TYPE_HTTPS: u16 = 65;

/// DNS class `IN` (Internet).
pub const CLASS_IN: u16 = 1;

/// DNS RCODE `NOERROR` (0).
pub const RCODE_NOERROR: u16 = 0;
/// DNS RCODE `FORMERR` (1): the server cannot read the query.
pub const RCODE_FORMERR: u16 = 1;
/// DNS RCODE `NXDOMAIN` (3).
pub const RCODE_NXDOMAIN: u16 = 3;
/// DNS RCODE `NOTIMP` (4): the server does not support this kind of query.
pub const RCODE_NOTIMP: u16 = 4;

/// RFC 9460 `SvcParamKey` for Encrypted Client Hello (`ech`).
pub const SVCB_PARAM_ECH: u16 = 5;
/// `SvcParamKey` for IPv4 addresses of the site.
const SVCB_PARAM_IPV4HINT: u16 = 4;
/// `SvcParamKey` for IPv6 addresses of the site.
const SVCB_PARAM_IPV6HINT: u16 = 6;

/// Bundled `CC0-1.0` `SafeSearch` rewrite table from `data/safesearch.toml`.
const BUNDLED_SAFESEARCH_TOML: &str = include_str!("../../../data/safesearch.toml");

/// Errors produced while parsing, rewriting, or encoding DNS wire-format packets.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DnsError {
    /// Packet ended before expected header, name, or record bytes were available.
    #[error("truncated DNS packet: {0}")]
    Truncated(&'static str),

    /// Message size or section record count exceeded safety bounds.
    #[error("DNS message exceeded resource limit: {0}")]
    LimitExceeded(&'static str),

    /// Compression pointer exceeded hop limit or pointed out of bounds / forward.
    #[error("invalid DNS compression pointer: {0}")]
    InvalidPointer(&'static str),

    /// Encountered an unsupported label type (high bits neither `00` nor `11`).
    #[error("unsupported DNS label flags: 0x{0:02x}")]
    UnsupportedLabelFlags(u8),

    /// Encoded or decoded domain name violated RFC 1035 length constraints.
    #[error("invalid domain name: {0}")]
    InvalidDomainName(String),

    /// Query packet had no question records.
    #[error("DNS packet contains no question section")]
    MissingQuestion,

    /// The packet is a response where a query was expected.
    #[error("DNS packet is a response, not a query")]
    NotAQuery,

    /// Malformed `SVCB`/`HTTPS` resource record data.
    #[error("malformed SVCB/HTTPS rdata: {0}")]
    MalformedSvcb(&'static str),

    /// An address in an answer has the wrong length.
    #[error("malformed address in a DNS answer")]
    MalformedAddress,

    /// Failed to load or parse `SafeSearch` configuration TOML.
    #[error("failed to parse SafeSearch map: {0}")]
    SafeSearchConfig(String),
}

/// Parsed 12-byte DNS header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsHeader {
    /// Transaction identifier.
    pub id: u16,
    /// Raw 16-bit flags field.
    pub flags: u16,
    /// Number of entries in the question section.
    pub qdcount: u16,
    /// Number of resource records in the answer section.
    pub ancount: u16,
    /// Number of resource records in the authority section.
    pub nscount: u16,
    /// Number of resource records in the additional section.
    pub arcount: u16,
}

impl DnsHeader {
    /// Returns `true` if the `QR` bit is set (message is a response).
    #[must_use]
    pub const fn is_response(&self) -> bool {
        (self.flags & 0x8000) != 0
    }

    /// Returns `true` if the `RD` (Recursion Desired) bit is set.
    #[must_use]
    pub const fn recursion_desired(&self) -> bool {
        (self.flags & 0x0100) != 0
    }

    /// Returns `true` if the `TC` bit is set (the message was cut to fit).
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        (self.flags & 0x0200) != 0
    }

    /// Returns the 4-bit `RCODE` value.
    #[must_use]
    pub const fn rcode(&self) -> u16 {
        self.flags & 0x000F
    }
}

/// Parsed DNS question entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    /// Normalized lowercase queried domain name (without trailing dot).
    pub name: String,
    /// Query type (`QTYPE`).
    pub qtype: u16,
    /// Query class (`QCLASS`).
    pub qclass: u16,
}

/// Parsed DNS resource record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    /// Owner domain name.
    pub name: String,
    /// Resource record type (`TYPE`).
    pub rtype: u16,
    /// Resource record class (`CLASS`).
    pub rclass: u16,
    /// Time to live in seconds.
    pub ttl: u32,
    /// Raw resource data (`RDATA`), with any embedded compressed domain names
    /// expanded for `CNAME` so records remain valid after re-encoding.
    pub rdata: Vec<u8>,
}

/// Complete parsed DNS wire-format message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsMessage {
    /// 12-byte header.
    pub header: DnsHeader,
    /// Question entries.
    pub questions: Vec<DnsQuestion>,
    /// Answer resource records.
    pub answers: Vec<DnsRecord>,
    /// Authority resource records.
    pub authorities: Vec<DnsRecord>,
    /// Additional resource records.
    pub additionals: Vec<DnsRecord>,
}

impl DnsMessage {
    /// Parse a raw DNS wire-format message (query or response).
    ///
    /// # Errors
    ///
    /// Returns [`DnsError`] if the packet is truncated or contains invalid names/pointers.
    pub fn parse(packet: &[u8]) -> Result<Self, DnsError> {
        if packet.len() < DNS_HEADER_LEN {
            return Err(DnsError::Truncated("packet shorter than 12-byte header"));
        }
        if packet.len() > MAX_DNS_MESSAGE_LEN {
            return Err(DnsError::LimitExceeded("packet exceeds 4096-byte bound"));
        }

        let header = DnsHeader {
            id: read_u16(packet, 0)?,
            flags: read_u16(packet, 2)?,
            qdcount: read_u16(packet, 4)?,
            ancount: read_u16(packet, 6)?,
            nscount: read_u16(packet, 8)?,
            arcount: read_u16(packet, 10)?,
        };
        if header.qdcount > MAX_DNS_QUESTIONS {
            return Err(DnsError::LimitExceeded("too many question entries"));
        }
        if header.ancount > MAX_DNS_RECORDS_PER_SECTION
            || header.nscount > MAX_DNS_RECORDS_PER_SECTION
            || header.arcount > MAX_DNS_RECORDS_PER_SECTION
        {
            return Err(DnsError::LimitExceeded(
                "too many resource records in section",
            ));
        }

        let mut offset = DNS_HEADER_LEN;

        let mut questions = Vec::with_capacity(usize::from(header.qdcount).min(16));
        for _ in 0..header.qdcount {
            let (name, next) = read_name(packet, offset)?;
            offset = next;
            let qtype = read_u16(packet, offset)?;
            let qclass = read_u16(packet, offset + 2)?;
            offset += 4;
            questions.push(DnsQuestion {
                name,
                qtype,
                qclass,
            });
        }

        let answers = parse_rr_section(packet, &mut offset, header.ancount)?;
        let authorities = parse_rr_section(packet, &mut offset, header.nscount)?;
        let additionals = parse_rr_section(packet, &mut offset, header.arcount)?;

        Ok(Self {
            header,
            questions,
            answers,
            authorities,
            additionals,
        })
    }

    /// Whether this is a standard query with one question and no records but additional ones.
    #[must_use]
    pub const fn is_plain_query(&self) -> bool {
        (self.header.flags & 0xF800) == 0
            && self.questions.len() == 1
            && self.answers.is_empty()
            && self.authorities.is_empty()
    }

    /// Whether this is a response with the ID and the questions of `query`.
    ///
    /// An error may also come as a header alone, which is how BIND and Unbound say that they cannot read a query.
    #[must_use]
    pub fn is_response_to(&self, query: &Self) -> bool {
        let is_bare_error = self.header.rcode() != RCODE_NOERROR
            && self.questions.is_empty()
            && self.answers.is_empty()
            && self.authorities.is_empty()
            && self.additionals.is_empty();
        self.header.is_response()
            && self.header.id == query.header.id
            && (self.questions == query.questions || is_bare_error)
    }

    /// Encode this [`DnsMessage`] into standard uncompressed wire-format bytes.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError`] if any domain name or record exceeds DNS wire limits.
    pub fn to_bytes(&self) -> Result<Vec<u8>, DnsError> {
        let mut out = Vec::with_capacity(512);
        let question_count = u16::try_from(self.questions.len())
            .map_err(|_| DnsError::InvalidDomainName("too many questions".to_owned()))?;
        let answer_count = u16::try_from(self.answers.len())
            .map_err(|_| DnsError::InvalidDomainName("too many answers".to_owned()))?;
        let authority_count = u16::try_from(self.authorities.len())
            .map_err(|_| DnsError::InvalidDomainName("too many authority records".to_owned()))?;
        let additional_count = u16::try_from(self.additionals.len())
            .map_err(|_| DnsError::InvalidDomainName("too many additional records".to_owned()))?;

        out.extend_from_slice(&self.header.id.to_be_bytes());
        out.extend_from_slice(&self.header.flags.to_be_bytes());
        out.extend_from_slice(&question_count.to_be_bytes());
        out.extend_from_slice(&answer_count.to_be_bytes());
        out.extend_from_slice(&authority_count.to_be_bytes());
        out.extend_from_slice(&additional_count.to_be_bytes());

        for q in &self.questions {
            write_name(&q.name, &mut out)?;
            out.extend_from_slice(&q.qtype.to_be_bytes());
            out.extend_from_slice(&q.qclass.to_be_bytes());
        }

        for rr in self
            .answers
            .iter()
            .chain(&self.authorities)
            .chain(&self.additionals)
        {
            write_rr(rr, &mut out)?;
        }

        Ok(out)
    }
}

/// Extract the primary queried domain, `QTYPE`, and `QCLASS` from a DNS query packet.
///
/// # Errors
///
/// Returns [`DnsError`] if the packet is malformed or has no question entries.
pub fn parse_query(packet: &[u8]) -> Result<DnsQuestion, DnsError> {
    let msg = DnsMessage::parse(packet)?;
    msg.questions
        .into_iter()
        .next()
        .ok_or(DnsError::MissingQuestion)
}

/// What a client sent to a DNS proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientQuery {
    /// A plain query, as [`DnsMessage::is_plain_query`] defines it, with its question.
    Plain(DnsQuestion),
    /// Anything else. The proxy sends this answer back and forwards nothing.
    Refused(Vec<u8>),
}

/// Read a packet that a client sent to a DNS proxy.
///
/// The refusal is a header alone: `NOTIMP` for another kind of query, and `FORMERR` for the rest.
///
/// # Errors
///
/// Returns [`DnsError`] for a packet that must get no answer: one without a whole header, and a response, because two
/// servers could otherwise answer each other for ever.
pub fn read_client_query(packet: &[u8]) -> Result<ClientQuery, DnsError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(DnsError::Truncated("packet shorter than 12-byte header"));
    }
    let id = read_u16(packet, 0)?;
    let flags = read_u16(packet, 2)?;
    if flags & 0x8000 != 0 {
        return Err(DnsError::NotAQuery);
    }
    if let Ok(mut message) = DnsMessage::parse(packet)
        && message.is_plain_query()
        && let Some(question) = message.questions.pop()
    {
        return Ok(ClientQuery::Plain(question));
    }
    let opcode = flags & 0x7800;
    let rcode = if opcode == 0 {
        RCODE_FORMERR
    } else {
        RCODE_NOTIMP
    };
    let mut refusal = Vec::with_capacity(DNS_HEADER_LEN);
    refusal.extend_from_slice(&id.to_be_bytes());
    // QR=1, the opcode and RD of the query, RA=1.
    refusal.extend_from_slice(&(0x8080 | opcode | (flags & 0x0100) | rcode).to_be_bytes());
    refusal.resize(DNS_HEADER_LEN, 0);
    Ok(ClientQuery::Refused(refusal))
}

/// Whether `packet` is a response with the ID of `query`. A receive loop passes over anything else.
///
/// This looks at the header only. [`DnsMessage::is_response_to`] says whether it answers the question.
#[must_use]
pub fn is_reply_packet(query: &[u8], packet: &[u8]) -> bool {
    packet.len() >= DNS_HEADER_LEN && query.get(..2) == packet.get(..2) && packet[2] & 0x80 != 0
}

/// Extract every name that a parsed DNS response leads to, for CNAME-cloaking inspection: the targets of `CNAME`,
/// `HTTPS` and `SVCB` records in all sections.
///
/// # Errors
///
/// Returns [`DnsError`] if a target cannot be read, so that the caller does not pass on a name it has not checked.
pub fn extract_alias_targets(msg: &DnsMessage) -> Result<Vec<String>, DnsError> {
    let mut targets = Vec::new();
    for rr in msg
        .answers
        .iter()
        .chain(&msg.authorities)
        .chain(&msg.additionals)
    {
        let target = match rr.rtype {
            TYPE_CNAME => read_name(&rr.rdata, 0)?.0,
            TYPE_HTTPS | TYPE_SVCB => {
                let end = svcb_target_end(&rr.rdata)?;
                read_name(&rr.rdata[..end], 2)?.0
            }
            _ => continue,
        };
        // The root stands for the owner of an SVCB record.
        if !target.is_empty() {
            targets.push(target);
        }
    }
    Ok(targets)
}

/// The addresses that a response gives an app to connect to, each with its time to live. They are in `A` and `AAAA`
/// records and in the address hints of `SVCB` and `HTTPS` records.
///
/// # Errors
///
/// Returns [`DnsError`] if one cannot be read.
pub fn answered_addresses(msg: &DnsMessage) -> Result<Vec<(IpAddr, u32)>, DnsError> {
    fn read<const N: usize>(bytes: &[u8]) -> Result<Vec<IpAddr>, DnsError>
    where
        IpAddr: From<[u8; N]>,
    {
        let (addresses, rest) = bytes.as_chunks::<N>();
        if addresses.is_empty() || !rest.is_empty() {
            return Err(DnsError::MalformedAddress);
        }
        Ok(addresses.iter().map(|&address| address.into()).collect())
    }

    let mut found = Vec::new();
    for rr in &msg.answers {
        let mut addresses = Vec::new();
        match rr.rtype {
            TYPE_A => addresses = read::<4>(&rr.rdata)?,
            TYPE_AAAA => addresses = read::<16>(&rr.rdata)?,
            TYPE_HTTPS | TYPE_SVCB => {
                let mut offset = svcb_target_end(&rr.rdata)?;
                while let Some((key, value)) = next_svcb_param(&rr.rdata, &mut offset)? {
                    match key {
                        SVCB_PARAM_IPV4HINT => addresses.extend(read::<4>(value)?),
                        SVCB_PARAM_IPV6HINT => addresses.extend(read::<16>(value)?),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        found.extend(addresses.into_iter().map(|address| (address, rr.ttl)));
    }
    Ok(found)
}

/// Build a DNS `NXDOMAIN` block response matching the incoming query's ID and question.
///
/// # Errors
///
/// Returns [`DnsError`] if the input query packet is malformed.
pub fn build_nxdomain_response(query_packet: &[u8]) -> Result<Vec<u8>, DnsError> {
    let query = DnsMessage::parse(query_packet)?;
    let question = query
        .questions
        .into_iter()
        .next()
        .ok_or(DnsError::MissingQuestion)?;

    let rd = query.header.flags & 0x0100;
    // QR=1 (0x8000), RA=1 (0x0080), preserve RD, RCODE=NXDOMAIN (3).
    let flags = 0x8080 | rd | RCODE_NXDOMAIN;

    let response = DnsMessage {
        header: DnsHeader {
            id: query.header.id,
            flags,
            qdcount: 1,
            ancount: 0,
            nscount: 0,
            arcount: 0,
        },
        questions: vec![question],
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
    };
    response.to_bytes()
}

/// Build a zero-IP (`0.0.0.0` for `A`, `::` for `AAAA`, `NOERROR` empty for other types)
/// block response matching the incoming query.
///
/// # Errors
///
/// Returns [`DnsError`] if the input query packet is malformed.
pub fn build_zero_ip_response(query_packet: &[u8], ttl: u32) -> Result<Vec<u8>, DnsError> {
    let query = DnsMessage::parse(query_packet)?;
    let question = query
        .questions
        .into_iter()
        .next()
        .ok_or(DnsError::MissingQuestion)?;

    let rd = query.header.flags & 0x0100;
    let flags = 0x8080 | rd | RCODE_NOERROR;

    let answers = match question.qtype {
        TYPE_A => vec![DnsRecord {
            name: question.name.clone(),
            rtype: TYPE_A,
            rclass: CLASS_IN,
            ttl,
            rdata: vec![0, 0, 0, 0],
        }],
        TYPE_AAAA => vec![DnsRecord {
            name: question.name.clone(),
            rtype: TYPE_AAAA,
            rclass: CLASS_IN,
            ttl,
            rdata: vec![0; 16],
        }],
        _ => Vec::new(),
    };

    let response = DnsMessage {
        header: DnsHeader {
            id: query.header.id,
            flags,
            qdcount: 1,
            ancount: u16::try_from(answers.len()).unwrap_or(0),
            nscount: 0,
            arcount: 0,
        },
        questions: vec![question],
        answers,
        authorities: Vec::new(),
        additionals: Vec::new(),
    };
    response.to_bytes()
}

/// Build a synthetic `CNAME` response redirecting a query to a `SafeSearch` / Restricted Mode VIP
/// (e.g., `forcesafesearch.google.com` or `restrict.youtube.com`).
///
/// # Errors
///
/// Returns [`DnsError`] if the query packet or target domain name is invalid.
pub fn build_safesearch_cname_response(
    query_packet: &[u8],
    target_cname: &str,
    ttl: u32,
) -> Result<Vec<u8>, DnsError> {
    let query = DnsMessage::parse(query_packet)?;
    let question = query
        .questions
        .into_iter()
        .next()
        .ok_or(DnsError::MissingQuestion)?;

    let mut cname_rdata = Vec::new();
    write_name(&normalize_domain(target_cname), &mut cname_rdata)?;

    let rd = query.header.flags & 0x0100;
    let flags = 0x8080 | rd | RCODE_NOERROR;

    let response = DnsMessage {
        header: DnsHeader {
            id: query.header.id,
            flags,
            qdcount: 1,
            ancount: 1,
            nscount: 0,
            arcount: 0,
        },
        questions: vec![question.clone()],
        answers: vec![DnsRecord {
            name: question.name,
            rtype: TYPE_CNAME,
            rclass: CLASS_IN,
            ttl,
            rdata: cname_rdata,
        }],
        authorities: Vec::new(),
        additionals: Vec::new(),
    };
    response.to_bytes()
}

/// Build the query that finds the addresses of `target_cname`, for a query whose name `SafeSearch` rewrites to it.
///
/// Everything but the name stays as in `query_packet`.
///
/// # Errors
///
/// Returns [`DnsError`] if the query packet or target domain name is invalid.
pub fn build_safesearch_query(
    query_packet: &[u8],
    target_cname: &str,
) -> Result<Vec<u8>, DnsError> {
    let mut query = DnsMessage::parse(query_packet)?;
    query
        .questions
        .first_mut()
        .ok_or(DnsError::MissingQuestion)?
        .name = normalize_domain(target_cname);
    query.to_bytes()
}

/// Build the whole answer to a query that `SafeSearch` rewrites: the alias, and what `target_response` says about it.
///
/// `target_response` answers the query of [`build_safesearch_query`]. A resolver that does not follow an alias
/// itself, such as the one in Android, needs this instead of [`build_safesearch_cname_response`].
///
/// # Errors
///
/// Returns [`DnsError`] if the query packet or target domain name is invalid.
pub fn build_safesearch_answer(
    query_packet: &[u8],
    target_cname: &str,
    ttl: u32,
    target_response: &DnsMessage,
) -> Result<Vec<u8>, DnsError> {
    let alias = build_safesearch_cname_response(query_packet, target_cname, ttl)?;
    let mut response = DnsMessage::parse(&alias)?;
    response.header.flags |= target_response.header.rcode();
    response
        .answers
        .extend(target_response.answers.iter().cloned());
    response.to_bytes()
}

/// Build a simple single-question DNS query packet (useful for testing and probing).
///
/// # Errors
///
/// Returns [`DnsError`] if `domain` is invalid.
pub fn build_query(id: u16, domain: &str, qtype: u16) -> Result<Vec<u8>, DnsError> {
    let msg = DnsMessage {
        header: DnsHeader {
            id,
            flags: 0x0100, // Standard query with RD=1
            qdcount: 1,
            ancount: 0,
            nscount: 0,
            arcount: 0,
        },
        questions: vec![DnsQuestion {
            name: normalize_domain(domain),
            qtype,
            qclass: CLASS_IN,
        }],
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
    };
    msg.to_bytes()
}

/// Strip RFC 9460 `ech` (`SvcParamKey = 5`) parameters from all `HTTPS` (Type 65) and
/// `SVCB` (Type 64) resource records in a DNS response packet.
///
/// Returns `(rewritten_packet, stripped_any)` where `stripped_any` is `true` if at least
/// one `ech` parameter was removed.
///
/// # Errors
///
/// Returns [`DnsError`] if the DNS packet or `SVCB`/`HTTPS` rdata is malformed.
pub fn strip_ech_from_response(response_packet: &[u8]) -> Result<(Vec<u8>, bool), DnsError> {
    let mut msg = DnsMessage::parse(response_packet)?;
    let mut stripped_any = false;

    for rr in msg
        .answers
        .iter_mut()
        .chain(&mut msg.authorities)
        .chain(&mut msg.additionals)
    {
        if rr.rtype == TYPE_HTTPS || rr.rtype == TYPE_SVCB {
            let (new_rdata, stripped) = strip_ech_from_svcb_rdata(&rr.rdata)?;
            if stripped {
                rr.rdata = new_rdata;
                stripped_any = true;
            }
        }
    }

    if !stripped_any {
        return Ok((response_packet.to_vec(), false));
    }

    let encoded = msg.to_bytes()?;
    Ok((encoded, true))
}

/// Strip `SvcParamKey = 5` (`ech`) from a single `SVCB`/`HTTPS` rdata payload while
/// preserving `SvcPriority`, `TargetName`, and all other `SvcParam`s (e.g., `alpn`, `ipv4hint`).
fn strip_ech_from_svcb_rdata(rdata: &[u8]) -> Result<(Vec<u8>, bool), DnsError> {
    let mut offset = svcb_target_end(rdata)?;
    // SvcPriority (2 bytes)
    let priority = &rdata[0..2];
    let target_name_bytes = &rdata[2..offset];

    // AliasMode (priority == 0) has no SvcParams.
    if priority == [0, 0] && offset == rdata.len() {
        return Ok((rdata.to_vec(), false));
    }

    let mut out = Vec::with_capacity(rdata.len());
    out.extend_from_slice(priority);
    out.extend_from_slice(target_name_bytes);

    let mut stripped = false;
    while let Some((param_key, value)) = next_svcb_param(rdata, &mut offset)? {
        if param_key == SVCB_PARAM_ECH {
            stripped = true;
        } else {
            // With its key and length.
            out.extend_from_slice(&rdata[offset - value.len() - 4..offset]);
        }
    }

    Ok((out, stripped))
}

/// The key and the value of the `SvcParam` at `offset`, which moves on to the next. `None` after the last.
fn next_svcb_param<'a>(
    rdata: &'a [u8],
    offset: &mut usize,
) -> Result<Option<(u16, &'a [u8])>, DnsError> {
    let rest = &rdata[*offset..];
    if rest.is_empty() {
        return Ok(None);
    }
    let Some((&[key_0, key_1, length_0, length_1], rest)) = rest.split_first_chunk() else {
        return Err(DnsError::MalformedSvcb("truncated SvcParam header"));
    };
    let length = usize::from(u16::from_be_bytes([length_0, length_1]));
    let value = rest
        .get(..length)
        .ok_or(DnsError::MalformedSvcb("truncated SvcParam value"))?;
    *offset += 4 + length;
    Ok(Some((u16::from_be_bytes([key_0, key_1]), value)))
}

/// Where the `TargetName` of an `SVCB`/`HTTPS` rdata payload ends. It starts at the third byte and is not
/// compressed (RFC 9460 Section 2.2).
fn svcb_target_end(rdata: &[u8]) -> Result<usize, DnsError> {
    if rdata.len() < 3 {
        return Err(DnsError::MalformedSvcb(
            "rdata shorter than priority + root target",
        ));
    }

    let mut offset = 2;
    loop {
        if offset >= rdata.len() {
            return Err(DnsError::MalformedSvcb("unterminated SVCB target name"));
        }
        let label_len = rdata[offset];
        offset += 1;
        if label_len == 0 {
            break;
        }
        if (label_len & 0xC0) != 0 {
            return Err(DnsError::MalformedSvcb(
                "compression pointer not permitted in SVCB target name",
            ));
        }
        let step = usize::from(label_len);
        if offset + step > rdata.len() {
            return Err(DnsError::MalformedSvcb("truncated SVCB target label"));
        }
        offset += step;
    }
    Ok(offset)
}

/// Provider rule loaded from `data/safesearch.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SafeSearchProvider {
    /// Human-readable description of this provider.
    #[serde(default)]
    pub description: String,
    /// Strict `SafeSearch` / Restricted Mode CNAME target.
    pub strict_cname: String,
    /// Optional moderate Restricted Mode CNAME target (e.g., `YouTube`).
    #[serde(default)]
    pub moderate_cname: Option<String>,
    /// Domains covered by this provider.
    pub domains: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct SafeSearchTomlFile {
    providers: BTreeMap<String, SafeSearchProvider>,
}

/// Compiled `SafeSearch` / Restricted Mode domain-to-CNAME rewrite map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeSearchMap {
    providers: BTreeMap<String, SafeSearchProvider>,
    domain_index: BTreeMap<String, String>,
}

impl SafeSearchMap {
    /// Load the bundled `CC0-1.0` `SafeSearch` map from `data/safesearch.toml`.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn bundled() -> Self {
        Self::from_toml_str(BUNDLED_SAFESEARCH_TOML)
            .expect("bundled data/safesearch.toml must be valid")
    }

    /// Parse a `SafeSearch` rewrite map from TOML text.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::SafeSearchConfig`] if TOML parsing fails.
    pub fn from_toml_str(toml_str: &str) -> Result<Self, DnsError> {
        let parsed: SafeSearchTomlFile =
            toml::from_str(toml_str).map_err(|e| DnsError::SafeSearchConfig(e.to_string()))?;

        let mut domain_index = BTreeMap::new();
        for (provider_name, provider) in &parsed.providers {
            let norm_provider = provider_name.trim().to_ascii_lowercase();
            for domain in &provider.domains {
                domain_index.insert(normalize_domain(domain), norm_provider.clone());
            }
        }

        Ok(Self {
            providers: parsed.providers,
            domain_index,
        })
    }

    /// Load a `SafeSearch` rewrite map from a TOML file on disk.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::SafeSearchConfig`] if reading or parsing fails.
    pub fn from_file(path: &Path) -> Result<Self, DnsError> {
        let raw =
            fs::read_to_string(path).map_err(|e| DnsError::SafeSearchConfig(e.to_string()))?;
        Self::from_toml_str(&raw)
    }

    /// Return the `SafeSearch` CNAME target for `domain` under `config`, if enabled.
    #[must_use]
    pub fn lookup_rewrite(&self, domain: &str, config: &SafeSearchConfig) -> Option<&str> {
        let norm = normalize_domain(domain);
        let provider_key = self.domain_index.get(&norm)?;
        let provider = self.providers.get(provider_key)?;

        let level = match provider_key.as_str() {
            "google" => config.google,
            "youtube" => config.youtube,
            "bing" => config.bing,
            "duckduckgo" => config.duckduckgo,
            _ => {
                // Non-core providers (e.g., Pixabay) follow strict if any SafeSearch is enabled.
                if config.google == SafeSearchLevel::Strict
                    || config.bing == SafeSearchLevel::Strict
                    || config.duckduckgo == SafeSearchLevel::Strict
                {
                    SafeSearchLevel::Strict
                } else {
                    SafeSearchLevel::Off
                }
            }
        };

        match level {
            SafeSearchLevel::Off => None,
            SafeSearchLevel::Moderate => provider
                .moderate_cname
                .as_deref()
                .or(Some(provider.strict_cname.as_str())),
            SafeSearchLevel::Strict => Some(provider.strict_cname.as_str()),
        }
    }

    /// Whether `SafeSearch` answers with `name` for some domain, whatever a policy says about it.
    #[must_use]
    pub fn is_answer(&self, name: &str) -> bool {
        let name = normalize_domain(name);
        let is_name = |cname: &String| normalize_domain(cname) == name;
        self.providers
            .values()
            .any(|p| is_name(&p.strict_cname) || p.moderate_cname.as_ref().is_some_and(is_name))
    }

    /// The domains that [`Self::lookup_rewrite`] answers with `name` under `config`.
    pub fn domains_answered_with(
        &self,
        name: &str,
        config: &SafeSearchConfig,
    ) -> impl Iterator<Item = &str> {
        let name = normalize_domain(name);
        self.domain_index
            .keys()
            .map(String::as_str)
            .filter(move |domain| {
                self.lookup_rewrite(domain, config)
                    .is_some_and(|answer| normalize_domain(answer) == name)
            })
    }

    /// Access all loaded providers.
    #[must_use]
    pub const fn providers(&self) -> &BTreeMap<String, SafeSearchProvider> {
        &self.providers
    }
}

fn parse_rr_section(
    packet: &[u8],
    offset: &mut usize,
    count: u16,
) -> Result<Vec<DnsRecord>, DnsError> {
    let mut records = Vec::with_capacity(usize::from(count).min(32));
    for _ in 0..count {
        let (name, next) = read_name(packet, *offset)?;
        *offset = next;
        let rtype = read_u16(packet, *offset)?;
        let rclass = read_u16(packet, *offset + 2)?;
        let ttl = read_u32(packet, *offset + 4)?;
        let rdlength = usize::from(read_u16(packet, *offset + 8)?);
        *offset += 10;

        let rdata_end = offset
            .checked_add(rdlength)
            .ok_or(DnsError::Truncated("rdata length overflow"))?;
        if rdata_end > packet.len() {
            return Err(DnsError::Truncated("record rdata exceeds packet length"));
        }

        // Expand compressed domain names inside CNAME rdata so re-encoding never breaks pointers.
        let rdata = if rtype == TYPE_CNAME {
            let (target, _) = read_name(packet, *offset)?;
            let mut expanded = Vec::new();
            write_name(&target, &mut expanded)?;
            expanded
        } else {
            packet[*offset..rdata_end].to_vec()
        };

        *offset = rdata_end;
        records.push(DnsRecord {
            name,
            rtype,
            rclass,
            ttl,
            rdata,
        });
    }
    Ok(records)
}

fn read_u16(buf: &[u8], offset: usize) -> Result<u16, DnsError> {
    let end = offset
        .checked_add(2)
        .ok_or(DnsError::Truncated("u16 offset overflow"))?;
    if end > buf.len() {
        return Err(DnsError::Truncated("unexpected EOF reading u16"));
    }
    Ok(u16::from_be_bytes([buf[offset], buf[offset + 1]]))
}

fn read_u32(buf: &[u8], offset: usize) -> Result<u32, DnsError> {
    let end = offset
        .checked_add(4)
        .ok_or(DnsError::Truncated("u32 offset overflow"))?;
    if end > buf.len() {
        return Err(DnsError::Truncated("unexpected EOF reading u32"));
    }
    Ok(u32::from_be_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ]))
}

/// Decode a DNS wire-format domain name at `start`, safely following compression pointers.
fn read_name(packet: &[u8], start: usize) -> Result<(String, usize), DnsError> {
    let mut labels: Vec<String> = Vec::new();
    let mut offset = start;
    let mut next_offset = start;
    let mut jumped = false;
    let mut hops = 0usize;
    let mut total_len = 0usize;

    loop {
        if offset >= packet.len() {
            return Err(DnsError::Truncated("unexpected EOF in domain name"));
        }

        let len_byte = packet[offset];
        if len_byte == 0 {
            if !jumped {
                next_offset = offset + 1;
            }
            break;
        }

        let tag = len_byte & 0xC0;
        if tag == 0xC0 {
            if offset + 1 >= packet.len() {
                return Err(DnsError::Truncated("truncated compression pointer"));
            }
            let ptr = usize::from(u16::from_be_bytes([len_byte & 0x3F, packet[offset + 1]]));
            if ptr >= packet.len() || ptr >= offset {
                return Err(DnsError::InvalidPointer(
                    "pointer out of bounds or non-backward",
                ));
            }
            if !jumped {
                next_offset = offset + 2;
                jumped = true;
            }
            hops += 1;
            if hops > MAX_POINTER_HOPS {
                return Err(DnsError::InvalidPointer("compression pointer loop"));
            }
            offset = ptr;
            continue;
        }

        if tag != 0 {
            return Err(DnsError::UnsupportedLabelFlags(len_byte));
        }

        let label_len = usize::from(len_byte);
        let label_start = offset + 1;
        let label_end = label_start + label_len;
        if label_end > packet.len() {
            return Err(DnsError::Truncated("domain label exceeds packet length"));
        }

        let label_str = std::str::from_utf8(&packet[label_start..label_end])
            .map_err(|_| DnsError::InvalidDomainName("non-UTF-8 label".to_owned()))?;
        total_len += label_len + usize::from(!labels.is_empty());
        if total_len > MAX_DOMAIN_LEN {
            return Err(DnsError::InvalidDomainName(
                "domain exceeds 253 bytes".to_owned(),
            ));
        }
        labels.push(label_str.to_ascii_lowercase());
        offset = label_end;
    }

    Ok((labels.join("."), next_offset))
}

fn write_name(domain: &str, out: &mut Vec<u8>) -> Result<(), DnsError> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        out.push(0);
        return Ok(());
    }
    if trimmed.len() > MAX_DOMAIN_LEN {
        return Err(DnsError::InvalidDomainName(format!(
            "domain '{trimmed}' exceeds {MAX_DOMAIN_LEN} characters"
        )));
    }

    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > MAX_LABEL_LEN {
            return Err(DnsError::InvalidDomainName(format!(
                "invalid label '{label}' in '{trimmed}'"
            )));
        }
        let len_u8 = u8::try_from(label.len())
            .map_err(|_| DnsError::InvalidDomainName("label too long".to_owned()))?;
        out.push(len_u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

fn write_rr(rr: &DnsRecord, out: &mut Vec<u8>) -> Result<(), DnsError> {
    write_name(&rr.name, out)?;
    out.extend_from_slice(&rr.rtype.to_be_bytes());
    out.extend_from_slice(&rr.rclass.to_be_bytes());
    out.extend_from_slice(&rr.ttl.to_be_bytes());
    let rdlen = u16::try_from(rr.rdata.len())
        .map_err(|_| DnsError::InvalidDomainName("rdata exceeds u16::MAX".to_owned()))?;
    out.extend_from_slice(&rdlen.to_be_bytes());
    out.extend_from_slice(&rr.rdata);
    Ok(())
}

/// An answer for `name` with records of a type, rdata and time to live.
#[cfg(test)]
pub(crate) fn build_test_answer(name: &str, records: &[(u16, Vec<u8>, u32)]) -> DnsMessage {
    let mut answer =
        DnsMessage::parse(&build_query(1, name, TYPE_A).expect("query")).expect("parse");
    answer.header.flags |= 0x8000;
    let record = |(rtype, rdata, ttl): &(u16, Vec<u8>, u32)| DnsRecord {
        name: name.to_owned(),
        rtype: *rtype,
        rclass: CLASS_IN,
        ttl: *ttl,
        rdata: rdata.clone(),
    };
    answer.answers = records.iter().map(record).collect();
    answer
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_svcb_rdata(priority: u16, target: &str, params: &[(u16, &[u8])]) -> Vec<u8> {
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&priority.to_be_bytes());
        write_name(target, &mut rdata).expect("encode svcb target");
        for (key, value) in params {
            rdata.extend_from_slice(&key.to_be_bytes());
            let len = u16::try_from(value.len()).expect("param len fits u16");
            rdata.extend_from_slice(&len.to_be_bytes());
            rdata.extend_from_slice(value);
        }
        rdata
    }

    #[test]
    fn parse_query_and_nxdomain_and_zero_ip_responses() {
        let query = build_query(0x1234, "Bad.Example.TEST.", TYPE_A).expect("build query");
        let parsed = parse_query(&query).expect("parse query");
        assert_eq!(parsed.name, "bad.example.test");
        assert_eq!(parsed.qtype, TYPE_A);
        assert_eq!(parsed.qclass, CLASS_IN);

        // NXDOMAIN response
        let nx = build_nxdomain_response(&query).expect("build nxdomain");
        let nx_msg = DnsMessage::parse(&nx).expect("parse nxdomain");
        assert_eq!(nx_msg.header.id, 0x1234);
        assert!(nx_msg.header.is_response());
        assert!(nx_msg.header.recursion_desired());
        assert_eq!(nx_msg.header.rcode(), RCODE_NXDOMAIN);
        assert_eq!(nx_msg.answers, []);

        // 0.0.0.0 response for A query
        let zero_a = build_zero_ip_response(&query, 60).expect("build zero A");
        let zero_a_msg = DnsMessage::parse(&zero_a).expect("parse zero A");
        assert_eq!(zero_a_msg.header.rcode(), RCODE_NOERROR);
        assert_eq!(zero_a_msg.answers.len(), 1);
        assert_eq!(zero_a_msg.answers[0].rtype, TYPE_A);
        assert_eq!(zero_a_msg.answers[0].rdata, vec![0, 0, 0, 0]);

        // :: response for AAAA query
        let query_aaaa = build_query(0x5678, "bad.example.test", TYPE_AAAA).expect("query AAAA");
        let zero_aaaa = build_zero_ip_response(&query_aaaa, 60).expect("build zero AAAA");
        let zero_aaaa_msg = DnsMessage::parse(&zero_aaaa).expect("parse zero AAAA");
        assert_eq!(zero_aaaa_msg.answers.len(), 1);
        assert_eq!(zero_aaaa_msg.answers[0].rtype, TYPE_AAAA);
        assert_eq!(zero_aaaa_msg.answers[0].rdata, vec![0; 16]);
    }

    #[test]
    fn safesearch_map_loads_bundled_toml_and_rewrites_cname() {
        let map = SafeSearchMap::bundled();
        let cfg = SafeSearchConfig {
            google: SafeSearchLevel::Strict,
            youtube: SafeSearchLevel::Moderate,
            bing: SafeSearchLevel::Strict,
            duckduckgo: SafeSearchLevel::Off,
            ..SafeSearchConfig::default()
        };

        assert_eq!(
            map.lookup_rewrite("WWW.GOOGLE.COM.", &cfg),
            Some("forcesafesearch.google.com")
        );
        for domain in ["google.co.nz", "www.google.co.nz", "www.google.com.br"] {
            let target = map.lookup_rewrite(domain, &cfg);
            assert_eq!(target, Some("forcesafesearch.google.com"), "{domain}");
        }
        assert_eq!(map.lookup_rewrite("mail.google.com", &cfg), None);
        assert_eq!(
            map.lookup_rewrite("m.youtube.com", &cfg),
            Some("restrictmoderate.youtube.com")
        );
        assert_eq!(
            map.lookup_rewrite("bing.com", &cfg),
            Some("strict.bing.com")
        );
        assert_eq!(map.lookup_rewrite("duckduckgo.com", &cfg), None);

        let strict_yt = SafeSearchConfig {
            youtube: SafeSearchLevel::Strict,
            ..cfg
        };
        assert_eq!(
            map.lookup_rewrite("www.youtube.com", &strict_yt),
            Some("restrict.youtube.com")
        );

        let query = build_query(0xABCD, "www.google.com", TYPE_A).expect("query");
        let rewritten = build_safesearch_cname_response(&query, "forcesafesearch.google.com", 300)
            .expect("build safesearch cname");
        let msg = DnsMessage::parse(&rewritten).expect("parse cname response");
        assert_eq!(msg.header.id, 0xABCD);
        assert_eq!(msg.answers.len(), 1);
        assert_eq!(msg.answers[0].rtype, TYPE_CNAME);
        assert_eq!(
            extract_alias_targets(&msg).expect("targets"),
            vec!["forcesafesearch.google.com".to_owned()]
        );
    }

    #[test]
    fn strip_ech_removes_param_5_from_https_and_svcb_preserving_other_params() {
        let alpn = b"\x02h2\x02h3";
        let ipv4hint = &[198, 51, 100, 10];
        let ech_config = &[0x00, 0x10, 0xFE, 0x0D, 0xAA, 0xBB, 0xCC, 0xDD];

        let https_rdata = build_svcb_rdata(
            1,
            "",
            &[(1, alpn), (4, ipv4hint), (SVCB_PARAM_ECH, ech_config)],
        );
        let svcb_rdata = build_svcb_rdata(1, "svc.example.com", &[(SVCB_PARAM_ECH, ech_config)]);

        let response = DnsMessage {
            header: DnsHeader {
                id: 0x2222,
                flags: 0x8180,
                qdcount: 1,
                ancount: 2,
                nscount: 0,
                arcount: 0,
            },
            questions: vec![DnsQuestion {
                name: "example.com".to_owned(),
                qtype: TYPE_HTTPS,
                qclass: CLASS_IN,
            }],
            answers: vec![
                DnsRecord {
                    name: "example.com".to_owned(),
                    rtype: TYPE_HTTPS,
                    rclass: CLASS_IN,
                    ttl: 300,
                    rdata: https_rdata,
                },
                DnsRecord {
                    name: "example.com".to_owned(),
                    rtype: TYPE_SVCB,
                    rclass: CLASS_IN,
                    ttl: 300,
                    rdata: svcb_rdata,
                },
            ],
            authorities: Vec::new(),
            additionals: Vec::new(),
        };

        let wire = response.to_bytes().expect("encode https response");
        let (stripped_wire, did_strip) = strip_ech_from_response(&wire).expect("strip ech");
        assert!(did_strip);

        // Stripping again must report false (idempotent).
        let (second_pass, stripped_again) =
            strip_ech_from_response(&stripped_wire).expect("second strip pass");
        assert!(!stripped_again);
        assert_eq!(second_pass, stripped_wire);

        // Verify ALPN and IPv4Hint remain intact while ECH is gone.
        let parsed = DnsMessage::parse(&stripped_wire).expect("reparse stripped");
        assert_eq!(parsed.answers.len(), 2);
        let expected_https = build_svcb_rdata(1, "", &[(1, alpn), (4, ipv4hint)]);
        let expected_svcb = build_svcb_rdata(1, "svc.example.com", &[]);
        assert_eq!(parsed.answers[0].rdata, expected_https);
        assert_eq!(parsed.answers[1].rdata, expected_svcb);
    }

    #[test]
    fn compressed_cname_response_parses_and_rejects_pointer_loops() {
        // Hand-crafted DNS response with compressed owner pointer (0xC0 0x0C) in answer.
        let mut pkt = vec![
            0x00, 0x42, // ID
            0x81, 0x80, // Flags (QR=1, RD=1, RA=1)
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x01, // ANCOUNT=1
            0x00, 0x00, // NSCOUNT=0
            0x00, 0x00, // ARCOUNT=0
            // Question at offset 12: "a.example.test"
            1, b'a', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 4, b't', b'e', b's', b't', 0,
            0x00, 0x01, // QTYPE=A
            0x00, 0x01, // QCLASS=IN
            // Answer: owner = pointer to offset 12
            0xC0, 0x0C, 0x00, 0x05, // TYPE=CNAME
            0x00, 0x01, // CLASS=IN
            0x00, 0x00, 0x00, 0x3C, // TTL=60
            0x00, 0x07, // RDLENGTH=7: "bad" + pointer to offset 14 ("example.test")
            3, b'b', b'a', b'd', 0xC0, 0x0E, 0x00, // extra byte adjusted below
        ];
        // Fix RDLENGTH to 6 (3 + 'b','a','d' + 0xC0 0x0E) and drop extra byte.
        pkt.pop();
        let rdlen_idx = pkt.len() - 8;
        pkt[rdlen_idx] = 0x00;
        pkt[rdlen_idx + 1] = 0x06;

        let msg = DnsMessage::parse(&pkt).expect("parse compressed cname");
        assert_eq!(msg.answers[0].name, "a.example.test");
        assert_eq!(
            extract_alias_targets(&msg).expect("targets"),
            vec!["bad.example.test".to_owned()]
        );

        // Pointer loop (offset 12 points to offset 12) must be rejected.
        let bad_loop = vec![
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C,
            0x00, 0x01, 0x00, 0x01,
        ];
        assert!(matches!(
            DnsMessage::parse(&bad_loop),
            Err(DnsError::InvalidPointer(_))
        ));

        // Truncated packet rejected cleanly.
        assert!(matches!(
            DnsMessage::parse(&[0x00, 0x01, 0x02]),
            Err(DnsError::Truncated(_))
        ));

        // Oversized packet and excessive section counts are bounded.
        assert!(matches!(
            DnsMessage::parse(&vec![0u8; MAX_DNS_MESSAGE_LEN + 1]),
            Err(DnsError::LimitExceeded(_))
        ));
        let mut excessive_qd = vec![0u8; DNS_HEADER_LEN];
        excessive_qd[4..6].copy_from_slice(&(MAX_DNS_QUESTIONS + 1).to_be_bytes());
        assert!(matches!(
            DnsMessage::parse(&excessive_qd),
            Err(DnsError::LimitExceeded(_))
        ));
        let mut excessive_an = vec![0u8; DNS_HEADER_LEN];
        excessive_an[6..8].copy_from_slice(&(MAX_DNS_RECORDS_PER_SECTION + 1).to_be_bytes());
        assert!(matches!(
            DnsMessage::parse(&excessive_an),
            Err(DnsError::LimitExceeded(_))
        ));
    }

    fn message(packet: &[u8]) -> DnsMessage {
        DnsMessage::parse(packet).expect("message")
    }

    #[test]
    fn a_plain_query_is_read_and_anything_else_is_refused_with_a_header() {
        let packet = build_query(7, "example.org", TYPE_A).expect("query");
        let query = message(&packet);
        let read = read_client_query(&packet).expect("read");
        assert_eq!(read, ClientQuery::Plain(query.questions[0].clone()));

        let refused = |packet: &[u8]| match read_client_query(packet) {
            Ok(ClientQuery::Refused(refusal)) => {
                assert_eq!(refusal.len(), DNS_HEADER_LEN);
                assert!(is_reply_packet(packet, &refusal));
                message(&refusal).header
            }
            other => panic!("not refused: {other:?}"),
        };
        let mut two = query.clone();
        two.questions.extend(query.questions.clone());
        for packet in [
            two.to_bytes().expect("bytes"),
            packet[..packet.len() - 1].to_vec(),
            packet[..DNS_HEADER_LEN].to_vec(),
            [packet.clone(), vec![0; MAX_DNS_MESSAGE_LEN]].concat()[..].to_vec(),
        ] {
            assert_eq!(refused(&packet).flags, 0x8180 | RCODE_FORMERR);
        }
        for opcode in [1, 2, 4, 5, 15] {
            let mut other = query.clone();
            other.header.flags = opcode << 11;
            let header = refused(&other.to_bytes().expect("bytes"));
            assert_eq!(header.flags, 0x8080 | (opcode << 11) | RCODE_NOTIMP);
        }

        let mut response = query;
        response.header.flags |= 0x8000;
        assert_eq!(
            read_client_query(&response.to_bytes().expect("bytes")),
            Err(DnsError::NotAQuery)
        );
        assert!(read_client_query(&packet[..DNS_HEADER_LEN - 1]).is_err());
        assert!(read_client_query(&[]).is_err());
    }

    #[test]
    fn a_response_has_the_id_and_the_question_or_is_an_error_alone() {
        let packet = build_query(7, "example.org", TYPE_A).expect("query");
        let query = message(&packet);
        let mut response = query.clone();
        response.header.flags = 0x8180;
        assert!(response.is_response_to(&query));
        response.questions.clear();
        assert!(!response.is_response_to(&query));
        response.header.flags |= RCODE_FORMERR;
        assert!(response.is_response_to(&query));
        response.header.id = 8;
        assert!(!response.is_response_to(&query));

        assert!(!is_reply_packet(&packet, &packet));
        assert!(is_reply_packet(
            &packet,
            &[&[0, 7, 0x80][..], &[0; 9]].concat()
        ));
        assert!(!is_reply_packet(
            &packet,
            &[&[0, 8, 0x80][..], &[0; 9]].concat()
        ));
        assert!(!is_reply_packet(&packet, &[0, 7, 0x80]));
    }

    #[test]
    fn every_name_that_a_response_leads_to_is_found() {
        let mut response = message(&build_query(7, "example.org", TYPE_HTTPS).expect("query"));
        let record = |rtype, rdata| DnsRecord {
            name: "example.org".to_owned(),
            rtype,
            rclass: CLASS_IN,
            ttl: 60,
            rdata,
        };
        let mut cname = Vec::new();
        write_name("a.test", &mut cname).expect("name");
        response.answers = vec![
            record(TYPE_CNAME, cname),
            record(TYPE_HTTPS, build_svcb_rdata(0, "b.test", &[])),
            record(TYPE_HTTPS, build_svcb_rdata(1, "", &[(1, b"\x02h2")])),
            record(TYPE_A, vec![192, 0, 2, 1]),
        ];
        response.authorities = vec![record(TYPE_SVCB, build_svcb_rdata(1, "c.test", &[]))];
        response.additionals = vec![record(TYPE_HTTPS, build_svcb_rdata(1, "d.test", &[]))];
        assert_eq!(
            extract_alias_targets(&response).expect("targets"),
            ["a.test", "b.test", "c.test", "d.test"]
        );

        // Cut, without an end, compressed, and not text.
        for rdata in [
            vec![0],
            vec![0, 1, 3, b'a'],
            vec![0, 1, 0xC0, 12],
            vec![0, 1, 1, 0xFF, 0],
        ] {
            response.answers = vec![record(TYPE_HTTPS, rdata)];
            assert!(extract_alias_targets(&response).is_err());
        }
    }

    #[test]
    fn an_answer_gives_its_addresses_and_hints() {
        let v6 = [0x20, 1, 0xD, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        // Priority 1, the owner itself as the target, and each parameter with its key and length.
        let hints = |v4: &[u8], length: u8| {
            let mut rdata = vec![0, 1, 0, 0, 1, 0, 3, 2, b'h', b'2', 0, 4, 0, length];
            rdata.extend(v4);
            rdata.extend([0, 6, 0, 16]);
            rdata.extend(v6);
            rdata
        };
        let two = hints(&[192, 0, 2, 2, 192, 0, 2, 3], 8);
        let answer = build_test_answer(
            "example.org",
            &[
                (TYPE_CNAME, vec![1, b'a', 0], 1),
                (TYPE_A, vec![192, 0, 2, 1], 2),
                (TYPE_AAAA, v6.to_vec(), 3),
                (TYPE_HTTPS, two, 4),
            ],
        );
        let v6 = IpAddr::from(v6);
        let expected = [
            ([192, 0, 2, 1].into(), 2),
            (v6, 3),
            ([192, 0, 2, 2].into(), 4),
            ([192, 0, 2, 3].into(), 4),
            (v6, 4),
        ];
        assert_eq!(answered_addresses(&answer).expect("readable"), expected);

        for (rtype, rdata) in [
            (TYPE_A, vec![192, 0, 2]),
            (TYPE_A, vec![]),
            (TYPE_A, vec![192, 0, 2, 1, 192, 0, 2, 2, 5]),
            (TYPE_AAAA, vec![192, 0, 2, 1]),
            (TYPE_HTTPS, hints(&[192, 0, 2, 2, 1], 5)),
            (TYPE_HTTPS, vec![0, 1, 0, 0, 4, 0, 9]),
        ] {
            let answer = build_test_answer("example.org", &[(rtype, rdata, 1)]);
            assert!(answered_addresses(&answer).is_err());
        }
    }
}
