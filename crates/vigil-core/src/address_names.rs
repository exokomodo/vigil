//! Which site names belong to an address, according to the DNS answers that a device let through.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::dns::{DnsError, DnsMessage, answered_addresses};
use crate::policy::normalize_domain;

/// Addresses that are remembered at a time. The one that would be forgotten first makes room for another.
const MAX_ADDRESSES: usize = 2_048;
/// Names for each address. Many sites can share one.
const MAX_NAMES: usize = 8;
/// How long a name counts after the last answer with it, at least and at most. In between, the answer says it. Apps use
/// an address for longer than they should.
const KEPT_SECS: (u64, u64) = (3_600, 24 * 3_600);

/// A bounded memory of DNS answers. It is kept in memory only.
#[derive(Debug, Default)]
pub struct AddressNames {
    /// Each name with the time at which it is forgotten.
    names: HashMap<IpAddr, Vec<(String, u64)>>,
}

impl AddressNames {
    /// Take over an answer that was let through. `now` is in seconds, from any clock that only goes forward.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError`] if an address in it cannot be read. Nothing is remembered then.
    pub fn remember(&mut self, answer: &DnsMessage, now: u64) -> Result<(), DnsError> {
        let addresses = answered_addresses(answer)?;
        let Some(question) = answer.questions.first() else {
            return Ok(());
        };
        let name = normalize_domain(&question.name);
        for (address, ttl) in addresses {
            let until = now + u64::from(ttl).clamp(KEPT_SECS.0, KEPT_SECS.1);
            if self.names.len() >= MAX_ADDRESSES && !self.names.contains_key(&address) {
                self.forget_one();
            }
            let names = self.names.entry(address).or_default();
            names.retain(|(known, end)| *end > now && *known != name);
            if names.len() >= MAX_NAMES {
                names.remove(0);
            }
            names.push((name.clone(), until));
        }
        Ok(())
    }

    /// The names of an address. Empty if no answer had it lately.
    #[must_use]
    pub fn of(&self, address: IpAddr, now: u64) -> Vec<String> {
        let names = self.names.get(&address).into_iter().flatten();
        names
            .filter(|(_, end)| *end > now)
            .map(|(name, _)| name.clone())
            .collect()
    }

    fn forget_one(&mut self) {
        let end = |names: &Vec<(String, u64)>| names.iter().map(|(_, end)| *end).max();
        let first = self.names.iter().min_by_key(|(_, names)| end(names));
        if let Some(address) = first.map(|(address, _)| *address) {
            self.names.remove(&address);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{TYPE_A, build_test_answer};

    fn answer(name: &str, address: [u8; 4], ttl: u32) -> DnsMessage {
        build_test_answer(name, &[(TYPE_A, address.to_vec(), ttl)])
    }

    #[test]
    fn a_name_counts_for_as_long_as_the_answer_says_within_bounds() {
        let address = [192, 0, 2, 1];
        for (ttl, kept) in [(0, 3_600), (7_200, 7_200), (u32::MAX, 24 * 3_600)] {
            let mut known = AddressNames::default();
            let answer = answer("Example.org.", address, ttl);
            known.remember(&answer, 50).expect("readable");
            assert_eq!(known.of(address.into(), 49 + kept), ["example.org"]);
            assert_eq!(known.of(address.into(), 50 + kept), [""; 0]);
        }
    }

    #[test]
    fn an_address_has_the_names_of_the_last_answers() {
        let address = [192, 0, 2, 1];
        let mut known = AddressNames::default();
        for number in 0..=MAX_NAMES {
            // The second one is asked for again and again.
            for name in [format!("n{number}.test"), "n1.test".to_owned()] {
                known.remember(&answer(&name, address, 0), 0).expect("ok");
            }
        }
        let names = known.of(address.into(), 1);
        assert_eq!(names.len(), MAX_NAMES);
        assert_eq!(names.last().map(String::as_str), Some("n1.test"));
        assert!(!names.contains(&"n0.test".to_owned()));
        assert_eq!(known.of([192, 0, 2, 2].into(), 1), [""; 0]);
    }

    #[test]
    fn the_address_that_ends_first_makes_room() {
        let mut known = AddressNames::default();
        let address = |number: usize| {
            let [.., high, low] = number.to_be_bytes();
            [198, 51, high, low]
        };
        for number in 0..=MAX_ADDRESSES {
            let now = u64::try_from(number).expect("small");
            let answer = answer("a.test", address(number), 0);
            known.remember(&answer, now).expect("ok");
        }
        assert_eq!(known.names.len(), MAX_ADDRESSES);
        assert_eq!(known.of(address(0).into(), 0), [""; 0]);
        assert_eq!(known.of(address(1).into(), 0), ["a.test"]);
    }

    #[test]
    fn of_an_answer_that_cannot_be_read_nothing_is_kept() {
        let good = (TYPE_A, vec![192, 0, 2, 1], 60);
        let answer = build_test_answer("a.test", &[good, (TYPE_A, vec![192, 0, 2], 60)]);
        let mut known = AddressNames::default();
        assert!(known.remember(&answer, 0).is_err());
        assert!(known.names.is_empty());
    }
}
