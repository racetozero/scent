//! The table of key bindings: dispatch, the footer and the help overlay all
//! read it. Esc (leave a mode) and Ctrl-C (quit) are handled before it.

use crossterm::event::{KeyCode, KeyModifiers};

use crate::app::View;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Quit,
    Help,
    NextView,
    PrevView,
    View(usize),
    Up,
    Down,
    PageUp,
    PageDown,
    Top,
    Bottom,
    Filter,
    Sort,
    Reverse,
    Blocked,
    Direction,
    External,
    Details,
    Pause,
    Export,
}

pub struct Binding {
    pub action: Action,
    pub keys: &'static [(KeyCode, KeyModifiers)],
    pub label: &'static str,
    pub short: &'static str,
    pub long: &'static str,
    /// Footer order: lower first; `None` keeps it out of the footer.
    pub footer: Option<u8>,
}

const NONE: KeyModifiers = KeyModifiers::NONE;

const fn key(c: char) -> (KeyCode, KeyModifiers) {
    (KeyCode::Char(c), NONE)
}

pub const BINDINGS: &[Binding] = &[
    Binding {
        action: Action::NextView,
        keys: &[(KeyCode::Tab, NONE)],
        label: "Tab",
        short: "view",
        long: "Next view",
        footer: Some(0),
    },
    Binding {
        action: Action::PrevView,
        keys: &[(KeyCode::BackTab, NONE)],
        label: "S-Tab",
        short: "back",
        long: "Previous view",
        footer: None,
    },
    Binding {
        action: Action::Filter,
        keys: &[key('/')],
        label: "/",
        short: "filter",
        long: "Filter rows by text (host, port, process)",
        footer: Some(1),
    },
    Binding {
        action: Action::Blocked,
        keys: &[key('b')],
        label: "b",
        short: "blocked",
        long: "Only blocked and partly blocked",
        footer: Some(2),
    },
    Binding {
        action: Action::Direction,
        keys: &[key('d')],
        label: "d",
        short: "direction",
        long: "Cycle egress, ingress and both",
        footer: Some(3),
    },
    Binding {
        action: Action::Details,
        keys: &[(KeyCode::Enter, NONE)],
        label: "Enter",
        short: "details",
        long: "Details of the selected row",
        footer: Some(4),
    },
    Binding {
        action: Action::Export,
        keys: &[key('e')],
        label: "e",
        short: "export",
        long: "Export the request (Markdown, CSV, JSON)",
        footer: Some(5),
    },
    Binding {
        action: Action::Sort,
        keys: &[key('s')],
        label: "s",
        short: "sort",
        long: "Sort by the next column",
        footer: Some(6),
    },
    Binding {
        action: Action::Reverse,
        keys: &[key('S')],
        label: "S",
        short: "reverse",
        long: "Reverse the sort order",
        footer: None,
    },
    Binding {
        action: Action::External,
        keys: &[key('x')],
        label: "x",
        short: "external",
        long: "Hide private and local destinations",
        footer: None,
    },
    Binding {
        action: Action::Pause,
        keys: &[key('p'), key(' ')],
        label: "p",
        short: "pause",
        long: "Freeze the view (capture goes on)",
        footer: Some(7),
    },
    Binding {
        action: Action::Help,
        keys: &[key('?')],
        label: "?",
        short: "help",
        long: "All keys",
        footer: Some(8),
    },
    Binding {
        action: Action::Quit,
        keys: &[key('q')],
        label: "q",
        short: "quit",
        long: "Quit (Ctrl-C also quits)",
        footer: Some(9),
    },
    Binding {
        action: Action::Up,
        keys: &[(KeyCode::Up, NONE), key('k')],
        label: "↑ k",
        short: "up",
        long: "Move up",
        footer: None,
    },
    Binding {
        action: Action::Down,
        keys: &[(KeyCode::Down, NONE), key('j')],
        label: "↓ j",
        short: "down",
        long: "Move down",
        footer: None,
    },
    Binding {
        action: Action::PageUp,
        keys: &[(KeyCode::PageUp, NONE)],
        label: "PgUp",
        short: "page up",
        long: "One page up",
        footer: None,
    },
    Binding {
        action: Action::PageDown,
        keys: &[(KeyCode::PageDown, NONE)],
        label: "PgDn",
        short: "page down",
        long: "One page down",
        footer: None,
    },
    Binding {
        action: Action::Top,
        keys: &[(KeyCode::Home, NONE), key('g')],
        label: "g",
        short: "top",
        long: "First row",
        footer: None,
    },
    Binding {
        action: Action::Bottom,
        keys: &[(KeyCode::End, NONE), key('G')],
        label: "G",
        short: "bottom",
        long: "Last row",
        footer: None,
    },
];

pub fn lookup(code: KeyCode, modifiers: KeyModifiers) -> Option<Action> {
    if let KeyCode::Char(c) = code
        && let Some(n) = c.to_digit(10)
        && (1..=View::ALL.len() as u32).contains(&n)
    {
        return Some(Action::View(n as usize - 1));
    }
    let modifiers = modifiers & !KeyModifiers::SHIFT;
    BINDINGS
        .iter()
        .find(|b| {
            b.keys
                .iter()
                .any(|&(k, m)| k == code && (m & !KeyModifiers::SHIFT) == modifiers)
        })
        .map(|b| b.action)
}

/// The footer hints, in order: (action, key, label).
pub fn footer() -> Vec<(Action, &'static str, &'static str)> {
    let mut list: Vec<&Binding> = BINDINGS.iter().filter(|b| b.footer.is_some()).collect();
    list.sort_by_key(|b| b.footer);
    list.into_iter()
        .map(|b| (b.action, b.label, b.short))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_key_is_bound_once() {
        let mut seen = std::collections::HashSet::new();
        for b in BINDINGS {
            for k in b.keys {
                // Lookup ignores Shift, so the test does too.
                assert!(
                    seen.insert((k.0, k.1 - KeyModifiers::SHIFT)),
                    "{:?} is bound twice",
                    k
                );
            }
        }
        assert_eq!(lookup(KeyCode::Char('3'), NONE), Some(Action::View(2)));
        assert_eq!(
            lookup(KeyCode::Char('S'), KeyModifiers::SHIFT),
            Some(Action::Reverse)
        );
        assert_eq!(lookup(KeyCode::Char('q'), NONE), Some(Action::Quit));
    }
}
