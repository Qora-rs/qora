//! Response compression policy.
//!
//! Compression is configured as a normal middleware entry (`name:
//! compression`). The policy is compiled once per route and the front-ends
//! perform the streaming encode, so disabled compression adds no per-request
//! work.

use serde::{Deserialize, Serialize};

use crate::config::ConfigValue;

/// Supported response encodings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompressionAlgorithm {
    Gzip,
    #[serde(rename = "br")]
    Brotli,
    Zstd,
}

impl CompressionAlgorithm {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Brotli => "br",
            Self::Zstd => "zstd",
        }
    }
}

/// User-facing `compression` middleware options.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct CompressionOptions {
    /// Setting this to `false` turns compression off for a route that would
    /// otherwise inherit a global compression policy.
    pub enabled: bool,
    /// Encoder level, 1..=9.
    pub level: u32,
    /// Accepted encodings, in no particular preference order (the client's
    /// `Accept-Encoding` order wins).
    pub algorithms: Vec<CompressionAlgorithm>,
    /// Do not compress responses whose declared `Content-Length` is smaller.
    pub min_size: usize,
}

impl Default for CompressionOptions {
    fn default() -> Self {
        Self {
            enabled: true,
            level: 6,
            algorithms: vec![
                CompressionAlgorithm::Brotli,
                CompressionAlgorithm::Gzip,
                CompressionAlgorithm::Zstd,
            ],
            min_size: 0,
        }
    }
}

/// Validated, immutable per-route compression policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressionPolicy {
    pub level: u32,
    pub algorithms: Box<[CompressionAlgorithm]>,
    pub min_size: usize,
}

impl CompressionPolicy {
    #[inline]
    pub fn allows(&self, algorithm: CompressionAlgorithm) -> bool {
        self.algorithms.contains(&algorithm)
    }
}

/// Parse and validate middleware options. `Ok(None)` means explicitly disabled.
pub fn parse_policy(options: &ConfigValue) -> Result<Option<CompressionPolicy>, String> {
    let opts: CompressionOptions = if options.is_null() {
        CompressionOptions::default()
    } else {
        CompressionOptions::deserialize(options.clone()).map_err(|err| err.to_string())?
    };
    if !opts.enabled {
        return Ok(None);
    }
    if !(1..=9).contains(&opts.level) {
        return Err(format!("level {} is outside 1..=9", opts.level));
    }
    if opts.algorithms.is_empty() {
        return Err("at least one algorithm is required".to_string());
    }
    let mut algorithms = Vec::with_capacity(opts.algorithms.len());
    for algorithm in opts.algorithms {
        if !algorithms.contains(&algorithm) {
            algorithms.push(algorithm);
        }
    }
    Ok(Some(CompressionPolicy {
        level: opts.level,
        algorithms: algorithms.into_boxed_slice(),
        min_size: opts.min_size,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_defaults_and_disabled() {
        let policy = parse_policy(&ConfigValue::Null).unwrap().unwrap();
        assert_eq!(policy.level, 6);
        assert!(policy.allows(CompressionAlgorithm::Gzip));
        assert!(parse_policy(&ConfigValue::map([("enabled", false.into())]))
            .unwrap()
            .is_none());
    }

    #[test]
    fn rejects_invalid_level_and_empty_algorithms() {
        assert!(parse_policy(&ConfigValue::map([("level", 0u64.into())])).is_err());
        assert!(parse_policy(&ConfigValue::map([(
            "algorithms",
            ConfigValue::Seq(vec![])
        )]))
        .is_err());
    }
}
