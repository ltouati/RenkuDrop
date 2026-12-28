// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::i18n::Catalog;
use renku_drop_core::model::ReceiveMode;
use renku_kit::{MenuItem, TopMenu};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropTab {
    Send,
    Receive,
    History,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropCmd {
    AddFiles,
    AddFolder,
    ClearQueue,
    ConnectByIp,
    OpenDownloads,
    Quit,
    Cut,
    Copy,
    Paste,
    SelectAll,
    SetTab(DropTab),
    SetReceiveMode(ReceiveMode),
    ConfigurePin,
    RenameDevice,
    RescanDevices,
    ClearHistory,
}

#[derive(Debug, Clone)]
pub struct DropMenuState {
    pub tab: DropTab,
    pub receive_mode: ReceiveMode,
    pub has_queue: bool,
    pub has_history: bool,
    pub has_snippet_selection: bool,
    pub can_copy: bool,
}

pub struct DropMenuSpec {
    pub menus: Vec<TopMenu>,
    pub item_cmds: Vec<Vec<Option<DropCmd>>>,
}

pub fn build_drop_menus(catalog: &Catalog, state: &DropMenuState) -> DropMenuSpec {
    let file_entries: Vec<(MenuItem, Option<DropCmd>)> = vec![
        (
            MenuItem::action(catalog.tr("Add Files…")).with_shortcut("Alt+O"),
            Some(DropCmd::AddFiles),
        ),
        (
            MenuItem::action(catalog.tr("Add Folder…")).with_shortcut("Alt+Shift+O"),
            Some(DropCmd::AddFolder),
        ),
        (
            MenuItem::action(catalog.tr("Clear Queue")).with_enabled(state.has_queue),
            Some(DropCmd::ClearQueue),
        ),
        (MenuItem::Separator, None),
        (
            MenuItem::action(catalog.tr("Connect by IP…")).with_shortcut("Alt+K"),
            Some(DropCmd::ConnectByIp),
        ),
        (
            MenuItem::action(catalog.tr("Open Downloads Folder")).with_shortcut("Alt+D"),
            Some(DropCmd::OpenDownloads),
        ),
        (MenuItem::Separator, None),
        (
            MenuItem::action(catalog.tr("Quit")).with_shortcut("Alt+Q"),
            Some(DropCmd::Quit),
        ),
    ];

    let edit_entries: Vec<(MenuItem, Option<DropCmd>)> = vec![
        (
            MenuItem::action(catalog.tr("Cut"))
                .with_shortcut("Alt+X")
                .with_enabled(state.tab == DropTab::Send && state.has_snippet_selection),
            Some(DropCmd::Cut),
        ),
        (
            MenuItem::action(catalog.tr("Copy"))
                .with_shortcut("Alt+C")
                .with_enabled(state.can_copy),
            Some(DropCmd::Copy),
        ),
        (
            MenuItem::action(catalog.tr("Paste"))
                .with_shortcut("Alt+V")
                .with_enabled(state.tab == DropTab::Send),
            Some(DropCmd::Paste),
        ),
        (
            MenuItem::action(catalog.tr("Select All"))
                .with_shortcut("Alt+A")
                .with_enabled(state.tab == DropTab::Send),
            Some(DropCmd::SelectAll),
        ),
        (MenuItem::Separator, None),
        (
            MenuItem::action(catalog.tr("Rename Device…")),
            Some(DropCmd::RenameDevice),
        ),
        (
            MenuItem::action(catalog.tr("Set Receive PIN…")),
            Some(DropCmd::ConfigurePin),
        ),
    ];

    let view_entries: Vec<(MenuItem, Option<DropCmd>)> = vec![
        (
            MenuItem::action(catalog.tr("Send"))
                .with_shortcut("Alt+1")
                .with_checked(state.tab == DropTab::Send),
            Some(DropCmd::SetTab(DropTab::Send)),
        ),
        (
            MenuItem::action(catalog.tr("Receive"))
                .with_shortcut("Alt+2")
                .with_checked(state.tab == DropTab::Receive),
            Some(DropCmd::SetTab(DropTab::Receive)),
        ),
        (
            MenuItem::action(catalog.tr("History"))
                .with_shortcut("Alt+3")
                .with_checked(state.tab == DropTab::History),
            Some(DropCmd::SetTab(DropTab::History)),
        ),
        (MenuItem::Separator, None),
        (
            MenuItem::action(catalog.tr("Ask First"))
                .with_checked(state.receive_mode == ReceiveMode::AskFirst),
            Some(DropCmd::SetReceiveMode(ReceiveMode::AskFirst)),
        ),
        (
            MenuItem::action(catalog.tr("Quick Save"))
                .with_checked(state.receive_mode == ReceiveMode::QuickSave),
            Some(DropCmd::SetReceiveMode(ReceiveMode::QuickSave)),
        ),
        (
            MenuItem::action(catalog.tr("Off"))
                .with_checked(state.receive_mode == ReceiveMode::Off),
            Some(DropCmd::SetReceiveMode(ReceiveMode::Off)),
        ),
        (MenuItem::Separator, None),
        (
            MenuItem::action(catalog.tr("Rescan Nearby Devices")).with_shortcut("Alt+R"),
            Some(DropCmd::RescanDevices),
        ),
        (
            MenuItem::action(catalog.tr("Clear History")).with_enabled(state.has_history),
            Some(DropCmd::ClearHistory),
        ),
    ];

    let pack = |label: &str, entries: Vec<(MenuItem, Option<DropCmd>)>| {
        let mut items = Vec::with_capacity(entries.len());
        let mut cmds = Vec::with_capacity(entries.len());
        for (it, cmd) in entries {
            items.push(it);
            cmds.push(cmd);
        }
        (TopMenu::new(label, items), cmds)
    };

    let (m_file, c_file) = pack(catalog.tr("File"), file_entries);
    let (m_edit, c_edit) = pack(catalog.tr("Edit"), edit_entries);
    let (m_view, c_view) = pack(catalog.tr("View"), view_entries);

    DropMenuSpec {
        menus: vec![m_file, m_edit, m_view],
        item_cmds: vec![c_file, c_edit, c_view],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_spec_indices_stay_in_sync() {
        let cat = Catalog::load(Some("en"));
        let spec = build_drop_menus(
            &cat,
            &DropMenuState {
                tab: DropTab::Send,
                receive_mode: ReceiveMode::AskFirst,
                has_queue: true,
                has_history: true,
                has_snippet_selection: true,
                can_copy: true,
            },
        );
        assert_eq!(spec.menus.len(), 3);
        for (m, c) in spec.menus.iter().zip(spec.item_cmds.iter()) {
            assert_eq!(m.items.len(), c.len());
        }
    }
}
