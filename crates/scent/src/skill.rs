//! `scent skill`: the agent skills, so a coding agent can drive scent from a
//! shell.
//!
//! The skills live in `.agents/skills/<name>/SKILL.md`, where
//! `npx skills add racetozero/scent` finds them. `cargo publish` packages only
//! files inside the crate, so `crates/scent/skills/<name>.md` holds copies; a
//! test keeps them equal.

use std::path::Path;

use serde_json::json;

use crate::output::{self, Code, Failure};

/// Every skill as (name, SKILL.md text).
pub const SKILLS: [(&str, &str); 2] = [
    ("scent", include_str!("../skills/scent.md")),
    ("scent-k8s", include_str!("../skills/scent-k8s.md")),
];

fn description(text: &str) -> &str {
    text.lines()
        .find_map(|line| line.strip_prefix("description: "))
        .unwrap_or_default()
}

fn install(dir: &Path) -> Result<Vec<String>, Failure> {
    let mut written = Vec::new();
    for (name, text) in SKILLS {
        let folder = dir.join(name);
        std::fs::create_dir_all(&folder).map_err(|e| {
            Failure::new(
                Code::Invalid,
                format!("cannot create {}: {e}", folder.display()),
            )
            .fix("Choose a writable folder for --install.")
        })?;
        let path = folder.join("SKILL.md");
        std::fs::write(&path, text).map_err(|e| {
            Failure::new(
                Code::Invalid,
                format!("cannot write {}: {e}", path.display()),
            )
        })?;
        written.push(path.display().to_string());
    }
    Ok(written)
}

pub fn run(args: crate::cli::SkillArgs, agent: bool) -> Result<i32, Failure> {
    if args.list {
        if agent {
            let list: Vec<_> = SKILLS
                .iter()
                .map(|(name, text)| json!({ "name": name, "description": description(text) }))
                .collect();
            output::print_envelope(json!(list), json!(null));
        } else {
            for (name, text) in SKILLS {
                println!("{name:<10} {}", description(text));
            }
        }
        return Ok(0);
    }
    if let Some(dir) = &args.install {
        let written = install(dir)?;
        if agent {
            output::print_envelope(json!({ "installed": written }), json!(null));
        } else {
            println!("Installed {} skills in {}", SKILLS.len(), dir.display());
        }
        return Ok(0);
    }
    let name = args.name.as_deref().unwrap_or("scent");
    let Some((_, text)) = SKILLS.iter().find(|(skill, _)| *skill == name) else {
        let names: Vec<&str> = SKILLS.iter().map(|(name, _)| *name).collect();
        return Err(
            Failure::new(Code::Invalid, format!("there is no skill named `{name}`"))
                .fix(format!("Use one of: {}.", names.join(", "))),
        );
    };
    if agent {
        output::print_envelope(json!({ "name": name, "skill": text }), json!(null));
    } else {
        // Plain Markdown, so `scent skill > SKILL.md` works.
        println!("{}", text.trim_end());
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The embedded copies equal `.agents/skills/<name>/SKILL.md`, and every
    /// skill there is embedded. `SCENT_UPDATE_SKILLS=1` rewrites the copies.
    #[test]
    fn embedded_skills_match_agents_skills() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let mut on_disk: Vec<String> = std::fs::read_dir(format!("{root}/.agents/skills"))
            .expect(".agents/skills")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        on_disk.sort();
        let embedded: Vec<&str> = SKILLS.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            on_disk, embedded,
            "add each skill in .agents/skills to SKILLS"
        );
        for (name, text) in SKILLS {
            let source = std::fs::read_to_string(format!("{root}/.agents/skills/{name}/SKILL.md"))
                .expect("SKILL.md");
            if std::env::var_os("SCENT_UPDATE_SKILLS").is_some() {
                std::fs::write(format!("{root}/crates/scent/skills/{name}.md"), &source)
                    .expect("write");
                continue;
            }
            assert!(
                source == text,
                "crates/scent/skills/{name}.md differs from .agents/skills/{name}/SKILL.md; run `SCENT_UPDATE_SKILLS=1 cargo test -p scent skills`"
            );
            assert!(
                text.starts_with(&format!("---\nname: {name}\n")),
                "{name}: front matter names the skill"
            );
            assert!(!description(text).is_empty(), "{name}: has a description");
        }
    }

    /// Every flag a skill tells agents to use exists.
    #[test]
    fn skills_only_name_real_flags() {
        use clap::CommandFactory;
        let mut known: Vec<String> = Vec::new();
        fn walk(command: &clap::Command, known: &mut Vec<String>) {
            for arg in command.get_arguments() {
                if let Some(long) = arg.get_long() {
                    known.push(format!("--{long}"));
                }
            }
            for sub in command.get_subcommands() {
                walk(sub, known);
            }
        }
        walk(&crate::cli::Cli::command(), &mut known);
        known.push("--help".into());
        known.push("--version".into());
        for (name, text) in SKILLS {
            for word in text.split(|c: char| c.is_whitespace() || "`()[],|\"'".contains(c)) {
                let flag = word
                    .split('=')
                    .next()
                    .unwrap_or(word)
                    .trim_end_matches(['.', ':']);
                if flag.starts_with("--")
                    && flag.len() > 2
                    && flag.chars().nth(2).is_some_and(|c| c.is_ascii_lowercase())
                {
                    assert!(
                        known.iter().any(|k| k == flag),
                        "{name} names `{flag}`, which scent does not have"
                    );
                }
            }
        }
    }
}
