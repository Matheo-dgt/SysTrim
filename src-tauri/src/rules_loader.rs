use crate::models::Rule;
use serde::Deserialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RulesError {
    #[error("Erreur de parsing TOML pour {file}: {source}")]
    Parse {
        file: &'static str,
        #[source]
        source: toml::de::Error,
    },
}

#[derive(Debug, Deserialize)]
struct RuleFile {
    rules: Vec<Rule>,
}

const WIN_TELEMETRY: &str = include_str!("../../rules/windows/telemetry.toml");
const WIN_BLOATWARE: &str = include_str!("../../rules/windows/bloatware.toml");
const WIN_PERFORMANCE: &str = include_str!("../../rules/windows/performance.toml");

const LINUX_SERVICES: &str = include_str!("../../rules/linux/services.toml");
const LINUX_PERFORMANCE: &str = include_str!("../../rules/linux/performance.toml");
const LINUX_CLEANUP: &str = include_str!("../../rules/linux/cleanup.toml");

pub fn load_rules_for_os(os_family: &str) -> Result<Vec<Rule>, RulesError> {
    let sources: &[(&'static str, &'static str)] = match os_family {
        "windows" => &[
            ("rules/windows/telemetry.toml", WIN_TELEMETRY),
            ("rules/windows/bloatware.toml", WIN_BLOATWARE),
            ("rules/windows/performance.toml", WIN_PERFORMANCE),
        ],
        "linux" => &[
            ("rules/linux/services.toml", LINUX_SERVICES),
            ("rules/linux/performance.toml", LINUX_PERFORMANCE),
            ("rules/linux/cleanup.toml", LINUX_CLEANUP),
        ],
        _ => &[],
    };

    let mut all_rules = Vec::new();
    for (file, raw) in sources {
        let parsed: RuleFile =
            toml::from_str(raw).map_err(|source| RulesError::Parse { file, source })?;
        all_rules.extend(parsed.rules);
    }

    Ok(all_rules)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn parses_all_windows_rules_with_unique_ids() {
        let rules = load_rules_for_os("windows").expect("Windows TOML rules should parse");
        assert!(!rules.is_empty());
        let ids: HashSet<_> = rules.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids.len(), rules.len(), "Duplicate Windows rule IDs found");
    }

    #[test]
    fn parses_all_linux_rules_with_unique_ids() {
        let rules = load_rules_for_os("linux").expect("Linux TOML rules should parse");
        assert!(!rules.is_empty());
        let ids: HashSet<_> = rules.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids.len(), rules.len(), "Duplicate Linux rule IDs found");
    }
}
