//! Checks a finished exit again, after the device has been forgotten.
//!
//! The device leaves a [`SoloExitProof`] behind for whoever undoes the rest of its setup with more rights than it had.
//! That one trusts neither the file nor the program that wrote it, so everything is checked here once more.
//!
//! **What a proof can show has limits.** The device key signs the notices, and whoever has that key can sign any notice.
//! Only the receipts come from outside the device, and they count for as much as is known about the server key.
//! [`ExitEvidence`] says which of these cases it is, and whoever tells a person about the exit has to say it too.

use serde::{Deserialize, Serialize};

use crate::protocol::{DevicePublicKey, ServerPublicKey};
use crate::solo_exit::{
    ExitNotice, ExitStep, SignedExitMessage, SoloExitError, check_chain, check_receipt_covers,
    read_exit_receipt, verify_exit_notice,
};
use crate::solo_exit_count::{ExitWay, LAST_DAY_SECS};

/// The notices of a finished exit and the receipts for them, so that they can be checked again after the device has been
/// forgotten. It holds no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SoloExitProof {
    /// The device that its person left.
    pub device_id: String,
    /// The key that signed the notices.
    pub device_pk_b64: String,
    /// The key that signed the receipts.
    pub server_pk_b64: String,
    /// How the device says that the person left. After a wait without the server there may be no receipts.
    pub way: ExitWay,
    /// Every notice, oldest first.
    pub notices: Vec<SignedExitMessage>,
    /// The receipts that the device got.
    pub receipts: Vec<SignedExitMessage>,
}

/// Which device was enrolled, from a source that the program that wrote the proof cannot change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolledDevice {
    /// The ID that the server gave the device.
    pub device_id: String,
    /// The key of that server.
    pub server_pk_b64: String,
}

/// What stands behind a finished exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitEvidence {
    /// The server signed that it had the notices of the start and of the last day, and that the wait lay between them. Its
    /// key is the one that is known for the device.
    ServerConfirmed,
    /// The same, but only the proof itself says which key is the server's.
    ServerKeyUnconfirmed,
    /// Only the device says that the time without the server had passed. The allies may not have heard of it.
    DeviceOnly,
}

/// A finished exit whose proof was checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinishedExit {
    /// The device that its person left.
    pub device_id: String,
    /// The exit.
    pub exit_id: String,
    /// When the person confirmed, by the wall clock of the device.
    pub finished_at: u64,
    /// What stands behind it.
    pub evidence: ExitEvidence,
    /// Whether there is a receipt for the notice of the end.
    pub end_has_receipt: bool,
}

impl SoloExitProof {
    /// Check everything that can be checked. `known` is the device that was enrolled, if there is a record of it that the
    /// writer of the proof cannot change.
    ///
    /// # Errors
    ///
    /// Returns [`SoloExitError`] if the proof is for another device or server than `known`, a signature is not good, the
    /// notices are not those of one exit that was finished, or the receipts do not fit the notices or the way out.
    pub fn verify(&self, known: Option<&EnrolledDevice>) -> Result<FinishedExit, SoloExitError> {
        if let Some(known) = known {
            if known.device_id != self.device_id {
                return Err(SoloExitError::AnotherDevice);
            }
            if known.server_pk_b64 != self.server_pk_b64 {
                return Err(SoloExitError::AnotherServer);
            }
        }
        let device_key = DevicePublicKey::from_base64url(&self.device_pk_b64)?;
        let server_key = ServerPublicKey::from_base64url(&self.server_pk_b64)?;

        let read = |message| verify_exit_notice(message, &self.device_id, &device_key);
        let notices: Vec<ExitNotice> = self.notices.iter().map(read).collect::<Result<_, _>>()?;
        let last = check_chain(&notices)?;
        if last.step != ExitStep::Finished {
            return Err(SoloExitError::NotFinished);
        }

        // The device sends no notice before the one before it has its receipt. So the receipts are for the first notices.
        if self.receipts.len() > notices.len() {
            return Err(SoloExitError::Damaged);
        }
        let mut received = Vec::new();
        for (message, notice) in self.receipts.iter().zip(&notices) {
            let receipt = read_exit_receipt(message, &server_key)?;
            check_receipt_covers(&receipt, notice)?;
            received.push((notice.step, receipt.received_at));
        }
        let received_at = |step| {
            let mut of_step = received.iter().filter(|(other, _)| *other == step);
            of_step.next().map(|(_, at)| *at)
        };
        let declared = received_at(ExitStep::Declared);
        let last_day = received_at(ExitStep::LastDay);
        let finished = received_at(ExitStep::Finished);

        // The last day comes only after a wait, and the wait starts with a receipt.
        let was_announced = notices
            .iter()
            .any(|notice| notice.step == ExitStep::LastDay);
        if was_announced && declared.is_none() {
            return Err(SoloExitError::WayNotProven);
        }
        let evidence = match self.way {
            ExitWay::WithoutServer => ExitEvidence::DeviceOnly,
            ExitWay::AfterTheWait => {
                // The server signs no receipt before these times.
                let before_last_day = last.wait_secs.saturating_sub(LAST_DAY_SECS);
                let waited = declared.zip(last_day).is_some_and(|(declared, last_day)| {
                    last_day >= declared.saturating_add(before_last_day)
                        && finished.is_none_or(|at| {
                            let last_day_over = last_day.saturating_add(LAST_DAY_SECS);
                            at >= last_day_over.max(declared.saturating_add(last.wait_secs))
                        })
                });
                if !waited {
                    return Err(SoloExitError::WayNotProven);
                }
                if known.is_some() {
                    ExitEvidence::ServerConfirmed
                } else {
                    ExitEvidence::ServerKeyUnconfirmed
                }
            }
        };
        Ok(FinishedExit {
            device_id: self.device_id.clone(),
            exit_id: last.exit_id.clone(),
            finished_at: last.device_unix_ts,
            evidence,
            end_has_receipt: finished.is_some(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{DeviceKeypair, ServerKeypair};
    use crate::solo_exit::{
        DAY_SECS, ExitReceipt, exit_wait_secs, new_exit_id, sign_exit_notice, sign_exit_receipt,
    };

    const DEVICE: &str = "dev_left";
    const T0: u64 = 1_797_532_800;
    const DAY: u64 = DAY_SECS;
    use ExitStep::{Cancelled, Declared, Finished, Lapsed, LastDay};

    /// The two keys, and an exit that they sign.
    struct Exit {
        device: DeviceKeypair,
        server: ServerKeypair,
        id: String,
    }

    impl Exit {
        fn new() -> Self {
            Self {
                device: DeviceKeypair::generate(),
                server: ServerKeypair::generate(),
                id: new_exit_id().expect("exit ID"),
            }
        }

        fn chain(&self, steps: &[ExitStep]) -> Vec<ExitNotice> {
            let mut notices: Vec<ExitNotice> = Vec::new();
            for step in steps {
                let previous = notices.last().map(|last| last.sha256().expect("digest"));
                notices.push(ExitNotice {
                    exit_id: self.id.clone(),
                    device_id: DEVICE.to_owned(),
                    step: *step,
                    wait_secs: exit_wait_secs(None),
                    device_unix_ts: T0 + 5,
                    previous_sha256: previous,
                });
            }
            notices
        }

        fn sign(&self, notices: &[ExitNotice]) -> Vec<SignedExitMessage> {
            let sign = |notice| sign_exit_notice(notice, &self.device).expect("sign");
            notices.iter().map(sign).collect()
        }

        fn receipt(&self, notice: &ExitNotice, received_at: u64) -> SignedExitMessage {
            let receipt = ExitReceipt {
                exit_id: notice.exit_id.clone(),
                device_id: notice.device_id.clone(),
                step: notice.step,
                notice_sha256: notice.sha256().expect("digest"),
                received_at,
                allies_told: 1,
            };
            sign_exit_receipt(&receipt, &self.server).expect("sign")
        }

        /// A proof with the notices of `steps`, the first of which arrived `days` after [`T0`].
        fn proof(&self, way: ExitWay, steps: &[ExitStep], days: &[u64]) -> SoloExitProof {
            let notices = self.chain(steps);
            let receipts = notices.iter().zip(days);
            SoloExitProof {
                device_id: DEVICE.to_owned(),
                device_pk_b64: self.device.public_key().to_base64url(),
                server_pk_b64: self.server.public_key().to_base64url(),
                way,
                notices: self.sign(&notices),
                receipts: receipts
                    .map(|(notice, day)| self.receipt(notice, T0 + day * DAY))
                    .collect(),
            }
        }

        fn ordinary(&self) -> SoloExitProof {
            let steps = [Declared, LastDay, Finished];
            self.proof(ExitWay::AfterTheWait, &steps, &[0, 13, 14])
        }

        fn known(&self) -> EnrolledDevice {
            EnrolledDevice {
                device_id: DEVICE.to_owned(),
                server_pk_b64: self.server.public_key().to_base64url(),
            }
        }

        #[track_caller]
        fn refusal(&self, proof: &SoloExitProof) -> SoloExitError {
            proof
                .verify(None)
                .expect_err("it holds without a known device");
            proof.verify(Some(&self.known())).expect_err("it holds")
        }
    }

    #[test]
    fn an_exit_after_the_wait_is_as_good_as_what_is_known_about_the_server() {
        let exit = Exit::new();
        let mut proof = exit.ordinary();
        let finished = proof.verify(Some(&exit.known())).expect("good");
        let expected = FinishedExit {
            device_id: DEVICE.to_owned(),
            exit_id: exit.id.clone(),
            finished_at: T0 + 5,
            evidence: ExitEvidence::ServerConfirmed,
            end_has_receipt: true,
        };
        assert_eq!(finished, expected);
        let unknown = proof.verify(None).expect("good").evidence;
        assert_eq!(unknown, ExitEvidence::ServerKeyUnconfirmed);

        // The server may refuse the notice of the end, or be gone by then.
        proof.receipts.pop();
        let finished = proof.verify(Some(&exit.known())).expect("good");
        assert_eq!(finished.evidence, ExitEvidence::ServerConfirmed);
        assert!(!finished.end_has_receipt);
    }

    #[test]
    fn nothing_makes_an_exit_without_the_server_look_confirmed() {
        let exit = Exit::new();
        let short = [Declared, Finished];
        let long = [Declared, LastDay, Finished];
        for (steps, days) in [
            (&short[..], &[][..]),
            (&short, &[0]),
            (&short, &[0, 40]),
            (&long, &[0]),
            (&long, &[0, 13]),
            (&long, &[0, 13, 14]),
        ] {
            let proof = exit.proof(ExitWay::WithoutServer, steps, days);
            for known in [None, Some(&exit.known())] {
                let finished = proof.verify(known).expect("good");
                assert_eq!(finished.evidence, ExitEvidence::DeviceOnly);
            }
        }
    }

    #[test]
    fn the_receipts_have_to_show_the_wait() {
        let exit = Exit::new();
        let after = ExitWay::AfterTheWait;
        let long = [Declared, LastDay, Finished];
        for proof in [
            exit.proof(after, &long, &[]),
            exit.proof(after, &long, &[0]),
            exit.proof(after, &long, &[0, 12]),
            exit.proof(after, &long, &[0, 12, 14]),
            exit.proof(after, &long, &[0, 13, 13]),
            // The last day is a whole one, however long ago the wait began.
            exit.proof(after, &long, &[0, 40, 40]),
            exit.proof(after, &[Declared, Finished], &[]),
            exit.proof(after, &[Declared, Finished], &[0, 30]),
            // The last day is announced only after the first receipt.
            exit.proof(ExitWay::WithoutServer, &long, &[]),
        ] {
            let refusal = exit.refusal(&proof);
            assert!(matches!(refusal, SoloExitError::WayNotProven));
        }
    }

    #[test]
    fn only_the_whole_chain_of_one_finished_exit_counts() {
        let exit = Exit::new();
        let way = ExitWay::WithoutServer;
        for steps in [
            &[Declared][..],
            &[Declared, LastDay],
            &[Declared, Cancelled],
            &[Declared, LastDay, Lapsed],
        ] {
            let refusal = exit.refusal(&exit.proof(way, steps, &[0]));
            assert!(matches!(refusal, SoloExitError::NotFinished));
        }
        for steps in [
            &[][..],
            &[Declared, Cancelled, Finished],
            &[Declared, Lapsed, Finished],
            &[Declared, LastDay, LastDay, Finished],
            &[Declared, Finished, Finished],
        ] {
            let refusal = exit.refusal(&exit.proof(way, steps, &[]));
            assert!(matches!(refusal, SoloExitError::Damaged));
        }

        let good = exit.ordinary();
        let mut without_start = good.clone();
        without_start.notices.remove(0);
        let mut without_last_day = good.clone();
        without_last_day.notices.remove(1);
        let mut swapped = good.clone();
        swapped.notices.swap(0, 1);
        let mut more_receipts = good.clone();
        more_receipts.receipts.push(good.receipts[2].clone());
        for bad in [without_start, without_last_day, swapped, more_receipts] {
            assert!(matches!(exit.refusal(&bad), SoloExitError::Damaged));
        }

        // The end of one exit after the start of another, and the same with another wait.
        let other = Exit {
            device: exit.device.clone(),
            server: exit.server.clone(),
            ..Exit::new()
        };
        let mut mixed = good.clone();
        mixed.notices[2] = other.ordinary().notices[2].clone();
        assert!(matches!(exit.refusal(&mixed), SoloExitError::Damaged));
        let mut notices = exit.chain(&[Declared, LastDay, Finished]);
        notices[2].wait_secs += DAY;
        let mut longer = good;
        longer.notices = exit.sign(&notices);
        assert!(matches!(exit.refusal(&longer), SoloExitError::Damaged));
    }

    #[test]
    fn a_receipt_counts_for_its_own_notice_only() {
        let exit = Exit::new();
        let good = exit.ordinary();
        let swap = |a, b| {
            let mut proof = good.clone();
            proof.receipts.swap(a, b);
            exit.refusal(&proof)
        };
        assert!(matches!(swap(0, 1), SoloExitError::AnotherStep));

        let mut twice = good.clone();
        twice.receipts[1] = twice.receipts[0].clone();
        assert!(matches!(exit.refusal(&twice), SoloExitError::AnotherStep));

        let mut without_first = good.clone();
        without_first.receipts.remove(0);
        let refusal = exit.refusal(&without_first);
        assert!(matches!(refusal, SoloExitError::AnotherStep));

        let earlier = Exit {
            device: exit.device.clone(),
            server: exit.server.clone(),
            ..Exit::new()
        };
        let mut from_earlier = good.clone();
        from_earlier.receipts = earlier.ordinary().receipts;
        let refusal = exit.refusal(&from_earlier);
        assert!(matches!(refusal, SoloExitError::AnotherExit));

        let mut notice = exit.chain(&[Declared]).remove(0);
        notice.device_unix_ts += 1;
        let mut another_notice = good.clone();
        another_notice.receipts[0] = exit.receipt(&notice, T0);
        let refusal = exit.refusal(&another_notice);
        assert!(matches!(refusal, SoloExitError::AnotherNotice));
    }

    #[test]
    fn signatures_of_others_and_of_other_messages_are_refused() {
        let exit = Exit::new();
        let good = exit.ordinary();
        let stranger = Exit::new();
        let with = |edit: &dyn Fn(&mut SoloExitProof)| {
            let mut proof = good.clone();
            edit(&mut proof);
            exit.refusal(&proof)
        };
        for refusal in [
            with(&|p| p.device_pk_b64 = stranger.device.public_key().to_base64url()),
            with(&|p| p.device_pk_b64 = "no key".to_owned()),
            with(&|p| p.notices[1].payload_jcs.push(' ')),
            with(&|p| p.notices = stranger.sign(&exit.chain(&[Declared, LastDay, Finished]))),
            with(&|p| p.notices.swap_with_slice(&mut p.receipts)),
            with(&|p| p.receipts[0] = p.notices[0].clone()),
            with(&|p| p.receipts[2].signature_ed25519 = p.receipts[1].signature_ed25519.clone()),
        ] {
            assert!(matches!(refusal, SoloExitError::Crypto(_)));
        }

        // The device key signs no receipt.
        let own = Exit {
            device: exit.device.clone(),
            server: exit.device.clone(),
            id: exit.id.clone(),
        };
        let refusal = with(&|p| p.receipts = own.ordinary().receipts);
        assert!(matches!(refusal, SoloExitError::Crypto(_)));
    }

    #[test]
    fn a_proof_for_another_device_or_server_is_refused_either_way() {
        let exit = Exit::new();
        let after = exit.ordinary();
        let without = exit.proof(ExitWay::WithoutServer, &[Declared, Finished], &[]);
        for proof in [&after, &without] {
            let mut known = exit.known();
            known.device_id = "dev_other".to_owned();
            let refusal = proof.verify(Some(&known)).expect_err("another device");
            assert!(matches!(refusal, SoloExitError::AnotherDevice));

            let mut known = exit.known();
            known.server_pk_b64 = Exit::new().known().server_pk_b64;
            let refusal = proof.verify(Some(&known)).expect_err("another server");
            assert!(matches!(refusal, SoloExitError::AnotherServer));

            // The file names a device that the notices are not for.
            let mut renamed = proof.clone();
            renamed.device_id = "dev_other".to_owned();
            let refusal = renamed.verify(None).expect_err("renamed");
            assert!(matches!(refusal, SoloExitError::AnotherDevice));
        }
    }

    #[test]
    fn a_file_with_a_field_that_is_not_known_is_not_read() {
        let mut file = serde_json::to_value(Exit::new().ordinary()).expect("json");
        serde_json::from_value::<SoloExitProof>(file.clone()).expect("readable");
        file["more"] = serde_json::json!(true);
        serde_json::from_value::<SoloExitProof>(file).expect_err("another field");
    }
}
