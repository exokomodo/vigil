//! Core cryptographic, policy evaluation, DNS/SNI/ECH packet inspection,
//! anti-bypass, offline challenge-response, wire-protocol, and clock-tamper
//! verification primitives for Vigil.

pub mod access_request;
pub mod address_names;
pub mod ally_request;
pub mod android_usage;
pub mod antibypass;
pub mod app_blocks;
pub mod app_limits;
mod app_list;
pub mod app_requests;
pub mod app_time;
mod app_uses;
pub mod block_choices;
pub mod blocklist;
pub mod browsers;
pub mod categories;
pub mod clock;
pub mod close_denied;
pub mod close_order;
pub mod content;
pub mod cross_check;
pub mod crypto;
pub mod day_counts;
pub mod device_clock;
pub mod dns;
pub mod enrollment;
pub mod excluded_sites;
pub mod grant_check;
pub mod grant_limits;
pub mod grant_use;
pub mod hidden_pictures;
mod http_host;
pub mod input_check;
pub mod interrupts;
pub mod jcs;
pub mod journal;
pub mod kept_journal;
pub mod key_check;
pub mod key_text;
pub mod known_browsers;
pub mod known_sites;
pub mod limit_reports;
pub mod list_sources;
pub mod log_chain;
pub mod log_removals;
pub mod media;
pub mod mobileconfig;
pub mod never_closed;
pub mod offline;
pub mod offline_opening;
pub mod other_profiles;
pub mod page_exclusions;
pub mod policy;
pub mod policy_changes;
pub mod policy_version;
pub mod process_names;
pub mod profiles;
pub mod protocol;
pub mod quic;
pub mod recovery;
pub mod release;
pub mod search_engines;
pub mod send_order;
pub mod sensitive_apps;
pub mod silence_limits;
pub mod site_request;
pub mod sni;
pub mod solo_exit;
pub mod solo_exit_count;
pub mod solo_exit_proof;
pub mod starter_sites;
pub mod tcp_relay;
pub mod text_judge;
pub mod unlisted_sites;
pub mod unnamed_connections;
pub mod url_filter;
pub mod usage;
pub mod usage_collect;
pub mod use_reports;

pub use access_request::{
    AccessRequest, AccessRequestError, AnswerNews, AskedFor, ListedRequest, MAX_REASON_CHARS,
    RequestState, SendResult, ShownRequest, Subject, UnconfirmedRequest, check_reason,
    news_of_answers, prepare_access_request, show_requests,
};
pub use address_names::AddressNames;
pub use ally_request::{ALLY_REQUEST_MOOD, ALLY_REQUEST_NOTE, AllyRequest, AskedAt};
pub use android_usage::{
    ANDROID_EVENT_TYPES, AndroidEvent, AndroidReading, AndroidUsage, UsageProblemReason,
    UsageProblemReport,
};
pub use antibypass::{
    AntiBypassDetector, BROWSER_VPN_DOMAINS, BypassFinding, DIRECT_DNS_PORTS, DOH_PORTS,
    DOH_PROVIDERS, DohProvider, EventReportRule, FIREFOX_DOH_CANARY_DOMAIN,
    ICLOUD_PRIVATE_RELAY_DOMAINS, KNOWN_TOR_PORTS, KNOWN_VPN_PORTS, TamperEventKind,
    TelemetrySeverity, is_known_doh_ip, known_doh_domains, known_doh_ipv4, known_doh_ipv6,
};
pub use app_blocks::{
    AppBlockReport, AppBlockStatus, AppBlockSteps, AppBlocks, AppNameError, AppRule, AppState,
    BudgetNotice, BudgetNoticeKind, GrantsNow, PhoneApp, PhoneNow, PhoneRoles, block_app,
    block_app_category, blocks_app_category, needs_usage,
};
pub use app_limits::{
    LimitProblem, MAX_APP_LIMITS, MAX_COOL_DOWN_MINUTES, MAX_DAILY_BUDGET_MINUTES, MAX_LIMIT_APPS,
    MAX_LIMIT_ID_LEN, MAX_LIMIT_SCHEDULES, MAX_OPENS_PER_DAY, PolicyLimitError,
    check_policy_limits,
};
pub use app_requests::{AppRestriction, apps_to_ask_for};
pub use app_time::{APP_TIME_LOOKAHEAD_SECS, AppTimeLeft};
pub use block_choices::{BlockChoice, BlockChoices, SearchSwitch};
pub use blocklist::{
    BLOCKLIST_ENTRY_LEN, BLOCKLIST_HEADER_LEN, BLOCKLIST_MAGIC, Blocklist, BlocklistBuilder,
    BlocklistError, BlocklistRef, ENTRY_KIND_EXACT, ENTRY_KIND_WILDCARD, MAX_BLOCKLIST_CATEGORIES,
    reverse_domain_into_buf,
};
pub use browsers::{BrowserProblem, BrowserReport, BrowserResolution, ExtensionState, PictureRule};
pub use categories::{CategoryListState, CategoryReport};
pub use clock::{ClockGuard, ClockHealth, ClockTamperReason, DEFAULT_MAX_WALL_DRIFT_SECS};
pub use close_denied::{
    CloseDeniedError, check_close_denied, closed_with_contents, closes_any_denied_app,
    closes_denied_app, denied_name_to_close, is_shared_name,
};
pub use close_order::{
    CLOSER_VERSION, CloseOrder, CloserAnswer, CloserMessage, CloserRefusal, CloserRequest,
    MAX_CLOSER_REQUEST_BYTES, ObservedProcess, is_account_of_a_person,
};
pub use content::{
    Confidence, ContentAction, ContentAnalysisState, ContentCategory, ContentFinding,
    ContentPlatform, ContentReport, ContentSurface, DropReason, DroppedFindings,
    MalformedContentReport, NotRegistrableDomain, RegistrableDomain, ReportedAnalysisState,
    is_random_event_id,
};
pub use cross_check::{
    CrossCheckRules, Evidence, Finding, FindingConfidence, FindingRule, HeartbeatSignal,
    LookupRule, PlainRule, RulesError, SignalKind, Silence, Timeline, UsageRule, UsageSignal,
};
pub use crypto::{
    CryptoError, GRANT_DOMAIN_PREFIX, ModeratorKeypair, ModeratorPublicKey, POLICY_DOMAIN_PREFIX,
    POLICY_V2_DOMAIN_PREFIX, PolicyRollbackError, PolicyTarget, PolicyVersionGuard, SignedEnvelope,
    TargetMismatch, VerifiedGrant, VerifiedPolicy, check_policy_validity, refuse_unlisted_sites,
    sign_grant, sign_policy, verify_grant, verify_policy, verify_policy_with_unlisted_sites,
};
pub use device_clock::{
    Anchored, AnswerFinding, AnswerRecord, AnswerTaken, DeviceClock, MAX_FOLLOWED_BACK_SECS,
};
pub use dns::{
    CLASS_IN, ClientQuery, DNS_HEADER_LEN, DnsError, DnsHeader, DnsMessage, DnsQuestion, DnsRecord,
    MAX_DNS_MESSAGE_LEN, MAX_DNS_QUESTIONS, MAX_DNS_RECORDS_PER_SECTION, RCODE_FORMERR,
    RCODE_NOERROR, RCODE_NOTIMP, RCODE_NXDOMAIN, SVCB_PARAM_ECH, SafeSearchMap, SafeSearchProvider,
    TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_HTTPS, TYPE_SVCB, answered_addresses,
    build_nxdomain_response, build_query, build_safesearch_answer, build_safesearch_cname_response,
    build_safesearch_query, build_zero_ip_response, extract_alias_targets, is_reply_packet,
    parse_query, read_client_query, strip_ech_from_response,
};
pub use enrollment::{
    Enrollment, EnrollmentAnswer, EnrollmentError, EnrollmentRequest, check_release_holders,
};
pub use excluded_sites::{
    ExcludedSitesError, MAX_EXCLUDED_SITES, check_excluded_sites, excluded_site,
};
pub use grant_check::{GrantNotUsable, GrantRefusal, check_device_grant, check_grant_usable};
pub use grant_limits::{
    GrantLimitError, MAX_START_DELAY_SECS, MAX_TRAVEL_WINDOW_SECS, check_grant_limits,
    max_grant_lifetime_secs,
};
pub use grant_use::{GrantUse, GrantUses, SINGLE_USE_SECS, records_use};
pub use hidden_pictures::{HiddenPicturesError, PictureHost, check_hidden_pictures};
pub use input_check::{
    InputError, validate_apk_checksum, validate_device_id, validate_https_url, validate_sha256_hex,
    validate_web_url,
};
pub use interrupts::{
    BlockWords, INTERRUPT_DELAY_SECONDS, INTERRUPT_WINDOW_MINUTES, InterruptPrompt, InterruptStep,
    Interrupts, InterruptsError, MAX_INTERRUPT_STEPS, WordsName, check_interrupts,
};
pub use jcs::{
    JcsError, canonicalize_json_str, canonicalize_value, to_canonical_bytes, to_canonical_string,
};
pub use journal::{
    JOURNAL_DOMAIN_PREFIX, JOURNAL_GENESIS_HASH, JournalChain, JournalEntry, JournalEntryBody,
    JournalError, JournalRecord, attach_journal_signature, journal_signing_message,
    sign_journal_entry, verify_journal_entry,
};
pub use kept_journal::{JournalDraft, KeptJournal, KeptJournalError};
pub use key_check::{
    KEY_CHECK_DOMAIN_PREFIX, KEY_CHECK_INTERVAL_SECS, KEY_CHECK_TEXT_PREFIX, KeyCheckChallenge,
    KeyCheckError, KeyCheckState,
};
pub use key_text::{
    KeyTextError, MODERATOR_KEY_TEXT_PREFIX, contains_signing_key, moderator_key_json,
    moderator_key_text, parse_moderator_key,
};
pub use known_sites::{
    KnownSiteRole, KnownSiteSource, KnownSiteSourceSummary, KnownSiteSources, KnownSiteText,
    KnownSitesError, KnownSitesSummary, NEVER_KNOWN_CATEGORIES,
};
pub use limit_reports::{AppLimitReport, DENIED_APPS_RULE, DeniedAppReport, LimitProblemReason};
pub use list_sources::{
    ListCompiler, ListSource, ListSourceError, ListSourceSummary, ListSources, blocked_help_site,
    denied_help_sites, is_help_site, keep_help_sites_open,
};
pub use log_chain::{
    ChainLink, ChainReport, ChainStart, ChainVerifier, LOG_CHECKPOINT_DOMAIN_PREFIX,
    LOG_ENTRY_DOMAIN_PREFIX, LOG_START_DOMAIN_PREFIX, LogChainError, LogCheckpoint, LogRow,
    SignedLogCheckpoint, sign_log_checkpoint, verify_log_checkpoint,
};
pub use log_removals::{LogRemoval, RemovalKind, RemovalList, RemovalListError, RemovalStarter};
pub use media::{RemovedMedia, contains_binary_data, contains_image, remove_media};
pub use mobileconfig::{
    DEFAULT_APP_BUNDLE_ID, DEFAULT_DNS_PROXY_BUNDLE_ID, DEFAULT_FILTER_EXTENSION_BUNDLE_ID,
    DEFAULT_MDM_ACCESS_RIGHTS, MdmCommand, MdmEnrollmentProfileOptions, MobileConfigOptions,
    PlistError, PlistValue, deterministic_profile_uuid, parse_plist_dict, render_mdm_command_plist,
    render_mdm_enrollment_mobileconfig, render_mobileconfig, xml_escape, xml_unescape,
};
pub use never_closed::is_never_closed;
pub use offline::{
    Challenge, DEFAULT_MAX_FAILED_ATTEMPTS_PER_HOUR, OFFLINE_DOMAIN, OfflineAction, OfflineError,
    OfflineSecret, OfflineTries, OfflineVerifier, RATE_LIMIT_WINDOW_SECS, compute_response_code,
    derive_offline_secret, device_short_id,
};
pub use offline_opening::{OfflineOpening, RunningOpening, SinceBoot};
pub use other_profiles::{OtherProfiles, OtherProfilesReport};
pub use policy::{
    AntiBypassConfig, AppLimit, AppSchedule, AppsConfig, CategoriesConfig, Decision,
    DecisionReason, DomainsConfig, EnforcementConfig, GrantScope, KeywordsConfig, LimitKind,
    LimitMode, LimitSchedule, LimitUsage, LocalAiConfig, LocalTimeContext, PolicyBundle,
    PolicyEvaluator, PolicyLayer, ProtectionTier, SafeSearchConfig, SafeSearchLevel, UnlockGrant,
    Weekday, merge_policy_layers, normalize_domain,
};
pub use policy_changes::{
    ChangeEffect, OtherUser, PolicyChange, denied_exact_names, policy_changes, unknown_settings,
    utc_date_text,
};
pub use policy_version::{
    FREE_POLICY_VERSIONS, MAX_POLICY_VERSION_STEP, PolicyVersionTooHigh, check_policy_version_step,
};
pub use process_names::{
    AppNames, LINUX_PROCESS_NAME_LEN, app_id_text, kept_by_linux, name_in_rules,
};
pub use profiles::{
    StarterProfileKind, StarterProfileMetadata, build_starter_policy, names_of_closed_browsers,
    starter_profile_catalog,
};
pub use protocol::{
    ANSWER_SIGNATURE_FIELD, DEVICE_REQUEST_DOMAIN_PREFIX, DeviceKeypair, DevicePublicKey,
    HEARTBEAT_ANSWER_DOMAIN_PREFIX, HEARTBEAT_DOMAIN_PREFIX, HealthFlags, HealthState,
    HeartbeatPayload, HeartbeatResponse, MAX_ONE_USE_GRANTS, MIN_ASKED_HEARTBEAT_SECS,
    SERVER_TIME_DOMAIN_PREFIX, ServerKeypair, ServerPublicKey, SignedHeartbeat, TelemetryCounters,
    TelemetryEvent, VerifiedHeartbeatAnswer, attach_heartbeat_signature,
    device_request_signing_message, heartbeat_may_be_recorded, heartbeat_may_be_unreadable,
    heartbeat_signing_message, next_heartbeat_wait, sign_device_request, sign_heartbeat,
    sign_heartbeat_answer, sign_server_time, verify_device_request, verify_heartbeat,
    verify_heartbeat_answer, verify_heartbeat_json, verify_server_time,
};
pub use quic::{
    QUIC_VERSION_1, QUIC_VERSION_2, QuicInitialHeader, QuicInspectResult,
    build_test_quic_initial_packet, build_test_quic_initial_part, inspect_quic_initial,
    is_quic_initial_packet, parse_quic_initial_header,
};
pub use recovery::{
    MAX_RECOVERY_EMAIL_LEN, RECOVERY_CHALLENGE_TEXT_PREFIX, RECOVERY_DOMAIN_PREFIX,
    RecoveryChallenge, RecoveryError,
};
pub use release::{
    CosignedEnvelope, CosignedKind, KEY_HOLDERS_DOMAIN_PREFIX, KeyHolderChange, KeySignature,
    MAX_COSIGNED_LIFETIME_SECS, MIN_RELEASE_THRESHOLD, RELEASE_DOMAIN_PREFIX, ReleaseError,
    ReleaseGrant, ReleaseKeyHolders, SOLE_HOLDER_DELAY_SECS, one_lost_key_locks_device,
    verify_key_holder_change, verify_release,
};
pub use search_engines::allowed_engines_without_safesearch;
pub use send_order::{SendOrder, take_out};
pub use silence_limits::{
    MAX_HEARTBEAT_GRACE_SECS, MAX_HEARTBEAT_INTERVAL_SECS, SilenceLimitError, check_silence_limits,
};
pub use site_request::{SiteRequestError, exact_site, is_shared_domain, whole_site};
pub use sni::{
    SniError, SniParseResult, build_test_client_hello_handshake, extract_client_hello_sni,
    extract_handshake_sni, wrap_tls_records,
};
pub use solo_exit::{
    EXIT_NOTICE_DOMAIN_PREFIX, EXIT_RECEIPT_DOMAIN_PREFIX, ExitNotice, ExitReceipt, ExitReport,
    ExitStep, ExitWaitError, MAX_EXIT_WAIT_DAYS, MIN_EXIT_WAIT_DAYS, SignedExitMessage,
    SoloExitConfigError, SoloExitError, SoloExitPolicy, check_exit_wait_days,
    check_solo_exit_config, exit_wait_secs, sign_exit_notice, sign_exit_receipt,
    verify_exit_notice, verify_exit_receipt,
};
pub use solo_exit_count::{
    CONFIRM_WITHIN_SECS, DECLARE_AGAIN_SECS, ExitMoment, ExitWay, LAST_DAY_SECS, SoloExit,
    WITHOUT_SERVER_SECS,
};
pub use solo_exit_proof::{EnrolledDevice, ExitEvidence, FinishedExit, SoloExitProof};
pub use starter_sites::is_starter_site;
pub use tcp_relay::{
    FirstStep, Greeting, MAX_GREETING_BYTES, first_step, is_public, read_first_bytes,
    read_greeting, read_quic_greeting,
};
pub use unlisted_sites::{
    CATEGORY_KNOWN_SITE, CATEGORY_PAGE_PART, CATEGORY_PAGE_STEP, CATEGORY_SYSTEM, MAX_HELPER_HOSTS,
    MAX_LEARNING_SECS, MAX_UNLISTED_SITES_POLICY_BYTES, PageHost, UnlistedSites,
    UnlistedSitesError, UnlistedSitesMode, check_unlisted_sites, is_list_digest,
};
pub use unnamed_connections::{UnnamedConnections, UnnamedConnectionsReport, UnnamedReason};
pub use url_filter::{
    KeywordList, KeywordListRegistry, ParsedUrl, SEARCH_QUERY_PARAMS, UrlDecisionReason,
    UrlFilterDecision, UrlFilterError, UrlFilterEvaluator, contains_whole_term,
    normalize_search_text, parse_url, percent_decode_repeated,
};
pub use usage::{
    AppCategory, AppId, USAGE_SCHEMA_VERSION, UsageAttributes, UsageEvent, UsageEventId,
    UsageEventName, UsageHour, UsagePeriod, UsageRecord, UsageReport, read_usage_report,
};
pub use usage_collect::{
    SENSITIVE_APP_ID, UNNAMED_APP_ID, UNNAMED_BROWSER_APP_ID, UsageAggregator, categorize_app,
    reported_attributes,
};
pub use use_reports::UseReports;
