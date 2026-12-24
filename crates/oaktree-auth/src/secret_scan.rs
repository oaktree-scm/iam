use crate::AuthEngine;
use crate::token::{CapabilityToken, TOKEN_PREFIX};
use oaktree_core::diff::split_lines_bytes;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretLeakFinding {
    pub path: String,
    pub line_number: usize,
    pub kind: String,
    pub live_token_id: Option<String>,
}

pub struct SecretPushScanner;

impl SecretPushScanner {
    pub fn scan(auth: &AuthEngine, path_label: &str, raw_bytes: &[u8]) -> Vec<SecretLeakFinding> {
        let mut findings = Vec::new();

        for (idx, line_bytes) in split_lines_bytes(raw_bytes).into_iter().enumerate() {
            let line = String::from_utf8_lossy(line_bytes);
            let line_no = idx + 1;

            let mut search_slice = line.as_ref();
            while let Some(pos) = search_slice.find(TOKEN_PREFIX) {
                let tail = &search_slice[pos..];
                let tok_len = tail
                    .find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-' | '.'))
                    .unwrap_or(tail.len());
                let candidate = &tail[..tok_len];
                if candidate.len() >= 48 {
                    let live_id = CapabilityToken::decode_unverified(candidate)
                        .ok()
                        .filter(|t| t.verify_signature(auth.keys()).is_ok())
                        .map(|t| t.claims.token_id);
                    findings.push(SecretLeakFinding {
                        path: path_label.to_string(),
                        line_number: line_no,
                        kind: "oaktree_capability_token".to_string(),
                        live_token_id: live_id,
                    });
                }
                search_slice = &tail[tok_len.max(TOKEN_PREFIX.len())..];
            }

            if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") {
                findings.push(SecretLeakFinding {
                    path: path_label.to_string(),
                    line_number: line_no,
                    kind: "private_key_pem".to_string(),
                    live_token_id: None,
                });
            }

            if contains_prefixed_token(&line, "AKIA", 20, |c| {
                c.is_ascii_uppercase() || c.is_ascii_digit()
            }) {
                findings.push(SecretLeakFinding {
                    path: path_label.to_string(),
                    line_number: line_no,
                    kind: "aws_access_key_id".to_string(),
                    live_token_id: None,
                });
            }

            if contains_prefixed_token(&line, "ghp_", 36, |c| c.is_ascii_alphanumeric())
                || contains_prefixed_token(&line, "github_pat_", 40, |c| {
                    c.is_ascii_alphanumeric() || c == '_'
                })
            {
                findings.push(SecretLeakFinding {
                    path: path_label.to_string(),
                    line_number: line_no,
                    kind: "external_vcs_pat".to_string(),
                    live_token_id: None,
                });
            }

            if contains_prefixed_token(&line, "sk_live_", 32, |c| c.is_ascii_alphanumeric()) {
                findings.push(SecretLeakFinding {
                    path: path_label.to_string(),
                    line_number: line_no,
                    kind: "stripe_live_secret_key".to_string(),
                    live_token_id: None,
                });
            }
        }

        findings
    }
}

fn contains_prefixed_token<F>(line: &str, prefix: &str, min_total_len: usize, valid_char: F) -> bool
where
    F: Fn(char) -> bool,
{
    let mut rest = line;
    while let Some(idx) = rest.find(prefix) {
        let after_prefix = &rest[idx + prefix.len()..];
        let tail_len = after_prefix
            .chars()
            .take_while(|c| valid_char(*c))
            .map(char::len_utf8)
            .sum::<usize>();
        if prefix.len() + tail_len >= min_total_len {
            return true;
        }
        rest = &rest[idx + prefix.len()..];
    }
    false
}
