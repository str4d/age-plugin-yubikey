use age_core::format::{FileKey, Stanza};
use age_plugin::{
    Callbacks, PluginHandler,
    identity::{self, IdentityPluginV1},
    recipient::{self, RecipientPluginV1},
};
use std::collections::{HashMap, HashSet};
use std::io;

use crate::{
    PLUGIN_NAME, Recipient, fl, key,
    native::{mlkem768p256tag, mlkem1024p384tag, p256tag},
    piv_p256,
};

#[cfg(test)]
mod tests;

pub(crate) struct Handler;

impl PluginHandler for Handler {
    type RecipientV1 = RecipientPlugin;
    type IdentityV1 = IdentityPlugin;

    fn recipient_v1(self) -> io::Result<Self::RecipientV1> {
        Ok(RecipientPlugin::default())
    }

    fn identity_v1(self) -> io::Result<Self::IdentityV1> {
        Ok(IdentityPlugin::default())
    }
}

#[derive(Debug, Default)]
pub(crate) struct RecipientPlugin {
    recipients: Vec<Recipient>,
    yubikeys: Vec<key::Stub>,
    advertised_pq: bool,
}

impl RecipientPluginV1 for RecipientPlugin {
    fn add_recipient(
        &mut self,
        index: usize,
        plugin_name: &str,
        bytes: &[u8],
    ) -> Result<(), recipient::Error> {
        if let Some(pk) = Recipient::from_bytes(plugin_name, bytes) {
            self.recipients.push(pk);
            Ok(())
        } else {
            Err(recipient::Error::Recipient {
                index,
                message: fl!("plugin-err-invalid-recipient"),
            })
        }
    }

    fn add_identity(
        &mut self,
        index: usize,
        plugin_name: &str,
        bytes: &[u8],
    ) -> Result<(), recipient::Error> {
        if let Some(stub) =
            if plugin_name == PLUGIN_NAME || plugin_name == mlkem1024p384tag::PLUGIN_NAME {
                key::Stub::from_bytes(bytes, index).filter(|s| s.accepts_plugin_name(plugin_name))
            } else {
                None
            }
        {
            self.yubikeys.push(stub);
            Ok(())
        } else {
            Err(recipient::Error::Identity {
                index,
                message: fl!("plugin-err-invalid-identity"),
            })
        }
    }

    fn labels(&mut self) -> HashSet<String> {
        // Typed stubs carry their recipient family in their binding, so labels can
        // be determined without hardware access. Legacy stubs are intentionally
        // excluded because their family is not encoded.
        let mut families = self
            .recipients
            .iter()
            .map(|recipient| recipient.is_hybrid())
            .chain(
                self.yubikeys
                    .iter()
                    .filter_map(|stub| (!stub.is_legacy()).then_some(stub.is_hybrid())),
            );
        let Some(first) = families.next() else {
            self.advertised_pq = false;
            return HashSet::new();
        };
        if families.any(|family| family != first) {
            return HashSet::new();
        }
        self.advertised_pq = first;
        if first {
            HashSet::from(["postquantum".to_owned()])
        } else {
            HashSet::new()
        }
    }

    fn wrap_file_keys(
        &mut self,
        file_keys: Vec<FileKey>,
        mut callbacks: impl Callbacks<recipient::Error>,
    ) -> io::Result<Result<Vec<Vec<Stanza>>, Vec<recipient::Error>>> {
        // Connect to any listed YubiKey identities to obtain the corresponding recipients.
        let mut yk_recipients = vec![];
        let mut yk_errors = vec![];
        for stub in &self.yubikeys {
            match stub.connect(&mut callbacks)? {
                Ok(Some(conn)) => yk_recipients.push(conn.recipient().clone()),
                Ok(None) => yk_errors.push(recipient::Error::Identity {
                    index: stub.identity_index,
                    message: fl!(
                        "plugin-err-yk-opening",
                        yubikey_serial = stub.serial.to_string(),
                    ),
                }),
                Err(e) => yk_errors.push(match e {
                    identity::Error::Identity { index, message } => {
                        recipient::Error::Identity { index, message }
                    }
                    // stub.connect() only returns identity::Error::Identity
                    _ => unreachable!(),
                }),
            }
        }

        // If any errors occurred while fetching recipients from YubiKeys, don't encrypt
        // the file to any of the other recipients. If label negotiation classified a stub
        // as unknown, refuse rather than emit an unlabelled PQ stanza.
        let all_recipients_match = self
            .recipients
            .iter()
            .chain(yk_recipients.iter())
            .all(|recipient| recipient.is_hybrid() == self.advertised_pq);
        Ok(if !yk_errors.is_empty() {
            Err(yk_errors)
        } else if !all_recipients_match {
            Err(vec![recipient::Error::Internal {
                message: fl!("plugin-err-mixed-recipients"),
            }])
        } else {
            Ok(file_keys
                .into_iter()
                .map(|file_key| {
                    self.recipients
                        .iter()
                        .map(|pk| pk.wrap_file_key(&file_key))
                        .chain(yk_recipients.iter().map(|pk| pk.wrap_file_key(&file_key)))
                        .collect()
                })
                .collect())
        })
    }
}

#[derive(Debug, Default)]
pub(crate) struct IdentityPlugin {
    yubikeys: Vec<key::Stub>,
}

impl IdentityPluginV1 for IdentityPlugin {
    fn add_identity(
        &mut self,
        index: usize,
        plugin_name: &str,
        bytes: &[u8],
    ) -> Result<(), identity::Error> {
        if let Some(stub) =
            if plugin_name == PLUGIN_NAME || plugin_name == mlkem1024p384tag::PLUGIN_NAME {
                key::Stub::from_bytes(bytes, index).filter(|s| s.accepts_plugin_name(plugin_name))
            } else {
                None
            }
        {
            self.yubikeys.push(stub);
            Ok(())
        } else {
            Err(identity::Error::Identity {
                index,
                message: fl!("plugin-err-invalid-identity"),
            })
        }
    }

    fn unwrap_file_keys(
        &mut self,
        files: Vec<Vec<Stanza>>,
        mut callbacks: impl Callbacks<identity::Error>,
    ) -> io::Result<HashMap<usize, Result<FileKey, Vec<identity::Error>>>> {
        let mut file_keys = HashMap::with_capacity(files.len());

        // Filter to files / stanzas for which we have matching YubiKeys
        // Preserve the original file and stanza indices for reporting decryption errors.
        type CandidateFiles = HashMap<usize, Vec<(usize, SupportedStanza)>>;
        let mut candidate_stanzas: Vec<(&key::Stub, CandidateFiles)> = self
            .yubikeys
            .iter()
            .map(|stub| (stub, HashMap::new()))
            .collect();

        for (file, stanzas) in files.into_iter().enumerate() {
            for (stanza_index, stanza) in stanzas.into_iter().enumerate() {
                match (
                    SupportedStanza::parse(stanza).map(|res| {
                        res.map_err(|_| identity::Error::Stanza {
                            file_index: file,
                            stanza_index,
                            message: fl!("plugin-err-invalid-stanza"),
                        })
                    }),
                    file_keys.contains_key(&file),
                ) {
                    // Only record candidate stanzas for files without structural errors.
                    (Some(Ok(line)), false) => {
                        // A legacy and a typed stub can name the same key, and short tags can collide.
                        for (stub, files) in candidate_stanzas.iter_mut() {
                            if line.matches_stub(stub) {
                                files
                                    .entry(file)
                                    .or_default()
                                    .push((stanza_index, line.clone()));
                            }
                        }
                    }
                    (Some(Err(e)), _) => {
                        // This is a structurally-invalid stanza, so we MUST return errors
                        // and MUST NOT unwrap any stanzas in the same file. Let's collect
                        // these errors to return to the client.
                        match file_keys.entry(file).or_insert_with(|| Err(vec![])) {
                            Err(errors) => errors.push(e),
                            Ok(_) => unreachable!(),
                        }
                        // Drop any existing candidate stanzas from this file.
                        for (_, candidates) in candidate_stanzas.iter_mut() {
                            candidates.remove(&file);
                        }
                    }
                    _ => (),
                }
            }
        }

        // Sort by effectiveness (YubiKey that can trial-decrypt the most stanzas)
        candidate_stanzas
            .sort_by_key(|(_, files)| files.values().map(|stanzas| stanzas.len()).sum::<usize>());
        candidate_stanzas.reverse();
        // Remove any YubiKeys without stanzas.
        candidate_stanzas
            .retain(|(_, files)| files.values().map(|stanzas| stanzas.len()).sum::<usize>() > 0);

        for (stub, files) in candidate_stanzas.iter_mut() {
            if files
                .keys()
                .all(|file_index| file_keys.contains_key(file_index))
            {
                continue;
            }

            let mut conn = match stub.connect(&mut callbacks)? {
                // The user skipped this YubiKey.
                Ok(None) => continue,
                // We connected to this YubiKey.
                Ok(Some(conn)) => conn,
                // We failed to connect to this YubiKey.
                Err(e) => {
                    callbacks.error(e)?.unwrap();
                    continue;
                }
            };

            if let Err(e) = conn.request_pin_if_necessary(&mut callbacks)? {
                callbacks.error(e)?.unwrap();
                continue;
            }

            for (&file_index, stanzas) in files.iter() {
                if file_keys.contains_key(&file_index) {
                    // We decrypted this file with an earlier YubiKey.
                    continue;
                }

                for &(stanza_index, ref line) in stanzas {
                    match line.unwrap_file_key(&mut conn) {
                        Ok(file_key) => {
                            // We've managed to decrypt this file!
                            file_keys.entry(file_index).or_insert(Ok(file_key));
                            break;
                        }
                        Err(_) => callbacks
                            .error(identity::Error::Stanza {
                                file_index,
                                stanza_index,
                                message: conn
                                    .take_hybrid_key_error()
                                    .unwrap_or_else(|| fl!("plugin-err-decryption-failed")),
                            })?
                            .unwrap(),
                    }
                }
            }

            conn.disconnect_without_reset();
        }
        Ok(file_keys)
    }
}

#[derive(Clone)]
pub(crate) enum SupportedStanza {
    PivP256(piv_p256::RecipientLine),
    P256Tag(p256tag::RecipientLine),
    MlKem768P256Tag(mlkem768p256tag::RecipientLine),
    MlKem1024P384Tag(mlkem1024p384tag::RecipientLine),
}

impl SupportedStanza {
    pub(crate) fn parse(stanza: Stanza) -> Option<Result<Self, ()>> {
        piv_p256::RecipientLine::from_stanza(&stanza)
            .map(|res| res.map(Self::PivP256))
            .or_else(|| {
                p256tag::RecipientLine::from_stanza(&stanza).map(|res| res.map(Self::P256Tag))
            })
            .or_else(|| {
                mlkem1024p384tag::RecipientLine::from_stanza(&stanza)
                    .map(|res| res.map(Self::MlKem1024P384Tag))
            })
            .or_else(|| {
                mlkem768p256tag::RecipientLine::from_stanza(stanza)
                    .map(|res| res.map(Self::MlKem768P256Tag))
            })
    }

    pub(crate) fn matches_stub(&self, stub: &key::Stub) -> bool {
        match self {
            SupportedStanza::PivP256(line) => {
                (stub.is_legacy() || stub.v2_digest(false).is_some())
                    && stub.short_tag() == line.tag
            }
            SupportedStanza::P256Tag(line) => line.matches_stub(stub),
            SupportedStanza::MlKem768P256Tag(line) => line.matches_stub(stub),
            SupportedStanza::MlKem1024P384Tag(line) => line.matches_stub(stub),
        }
    }

    pub(crate) fn unwrap_file_key(&self, conn: &mut key::Connection) -> Result<FileKey, ()> {
        match self {
            SupportedStanza::PivP256(line) => line.unwrap_file_key(conn),
            SupportedStanza::P256Tag(line) => line.unwrap_file_key(conn),
            SupportedStanza::MlKem768P256Tag(line) => line.unwrap_file_key(conn),
            SupportedStanza::MlKem1024P384Tag(line) => line.unwrap_file_key(conn),
        }
    }
}
