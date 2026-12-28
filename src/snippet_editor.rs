// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use renku_drop_core::model::{MAX_TEXT_SNIPPET_BYTES, sanitize_multiline_text};

const MAX_SNIPPET_LINES: usize = 2000;

/// Soft-wrapped visual row derived from a logical line in `SnippetBuffer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisualRow {
    pub line_idx: usize,
    pub start_char: usize,
    pub end_char: usize,
    pub display_text: String,
    pub char_display_bytes: Vec<usize>,
}

impl VisualRow {
    pub fn display_byte_for_col(&self, col: usize) -> usize {
        let rel = col.saturating_sub(self.start_char);
        let idx = rel.min(self.char_display_bytes.len().saturating_sub(1));
        self.char_display_bytes.get(idx).copied().unwrap_or(0)
    }

    pub fn col_for_display_byte(&self, byte_idx: usize) -> usize {
        let mut best_rel = 0usize;
        let mut best_dist = usize::MAX;
        for (rel, &b) in self.char_display_bytes.iter().enumerate() {
            let d = b.abs_diff(byte_idx);
            if d < best_dist {
                best_dist = d;
                best_rel = rel;
            }
        }
        self.start_char + best_rel
    }
}

pub fn wrap_line_visual_rows(line_idx: usize, line: &str, max_cols: usize) -> Vec<VisualRow> {
    let limit = max_cols.max(8);
    let chars: Vec<char> = line.chars().collect();
    if chars.is_empty() {
        return vec![VisualRow {
            line_idx,
            start_char: 0,
            end_char: 0,
            display_text: String::new(),
            char_display_bytes: vec![0],
        }];
    }
    let mut rows = Vec::new();
    let mut start = 0usize;
    while start < chars.len() {
        let mut end = start;
        let mut width = 0usize;
        let mut last_space = None;
        while end < chars.len() {
            let ch = chars[end];
            let w = if ch == '\t' || ch as u32 >= 0x2E80 {
                2
            } else {
                1
            };
            if width > 0 && width + w > limit {
                break;
            }
            if ch == ' ' {
                last_space = Some(end);
            }
            width += w;
            end += 1;
        }
        if end < chars.len()
            && let Some(sp) = last_space
            && sp > start
        {
            end = sp + 1;
        }
        let mut display_text = String::new();
        let mut char_display_bytes = Vec::with_capacity(end - start + 1);
        for &ch in &chars[start..end] {
            char_display_bytes.push(display_text.len());
            if ch == '\t' {
                display_text.push_str("  ");
            } else {
                display_text.push(ch);
            }
        }
        char_display_bytes.push(display_text.len());
        rows.push(VisualRow {
            line_idx,
            start_char: start,
            end_char: end,
            display_text,
            char_display_bytes,
        });
        start = end;
    }
    rows
}

/// Zero-reflow multi-line text buffer with selection for Drop's text snippet composer.
#[derive(Debug, Clone)]
pub struct SnippetBuffer {
    pub lines: Vec<String>,
    pub cursor_line: usize,
    pub cursor_col: usize,
    pub sel_anchor: Option<(usize, usize)>,
    pub rev: u64,
}

impl SnippetBuffer {
    pub fn new(initial: &str) -> Self {
        let mut buf = Self {
            lines: vec![String::new()],
            cursor_line: 0,
            cursor_col: 0,
            sel_anchor: None,
            rev: 1,
        };
        if !initial.is_empty() {
            buf.set_text(initial);
        }
        buf
    }

    pub fn set_text(&mut self, text: &str) {
        let clean = sanitize_multiline_text(text);
        self.lines = if clean.is_empty() {
            vec![String::new()]
        } else {
            clean
                .split('\n')
                .take(MAX_SNIPPET_LINES)
                .map(String::from)
                .collect()
        };
        self.cursor_line = self.lines.len().saturating_sub(1);
        self.cursor_col = self.line_len(self.cursor_line);
        self.sel_anchor = None;
        self.rev = self.rev.wrapping_add(1);
    }

    pub fn clear(&mut self) {
        self.lines = vec![String::new()];
        self.cursor_line = 0;
        self.cursor_col = 0;
        self.sel_anchor = None;
        self.rev = self.rev.wrapping_add(1);
    }

    pub fn text(&self) -> String {
        self.lines.join("\n")
    }

    pub fn is_empty(&self) -> bool {
        self.lines.iter().all(|l| l.is_empty())
    }

    pub fn line_len(&self, line_idx: usize) -> usize {
        self.lines
            .get(line_idx)
            .map_or(0, |l| l.chars().count())
    }

    fn clamp_cursor(&mut self) {
        if self.lines.is_empty() {
            self.lines.push(String::new());
        }
        self.cursor_line = self.cursor_line.min(self.lines.len() - 1);
        self.cursor_col = self.cursor_col.min(self.line_len(self.cursor_line));
    }

    pub fn selection_range(&self) -> Option<((usize, usize), (usize, usize))> {
        let (al, ac) = self.sel_anchor?;
        let cur = (self.cursor_line, self.cursor_col);
        let anc = (
            al.min(self.lines.len().saturating_sub(1)),
            ac.min(self.line_len(al.min(self.lines.len().saturating_sub(1)))),
        );
        if anc == cur {
            None
        } else if anc < cur {
            Some((anc, cur))
        } else {
            Some((cur, anc))
        }
    }

    pub fn has_selection(&self) -> bool {
        self.selection_range().is_some()
    }

    pub fn clear_selection(&mut self) {
        self.sel_anchor = None;
    }

    pub fn select_all(&mut self) {
        self.clamp_cursor();
        self.sel_anchor = Some((0, 0));
        self.cursor_line = self.lines.len() - 1;
        self.cursor_col = self.line_len(self.cursor_line);
    }

    pub fn set_cursor_ext(&mut self, line: usize, col: usize, extend: bool) {
        self.clamp_cursor();
        if extend {
            if self.sel_anchor.is_none() {
                self.sel_anchor = Some((self.cursor_line, self.cursor_col));
            }
        } else {
            self.sel_anchor = None;
        }
        self.cursor_line = line.min(self.lines.len() - 1);
        self.cursor_col = col.min(self.line_len(self.cursor_line));
    }

    pub fn select_word_at(&mut self, line: usize, col: usize) {
        let l = line.min(self.lines.len().saturating_sub(1));
        let chars: Vec<char> = self.lines[l].chars().collect();
        if chars.is_empty() {
            self.set_cursor_ext(l, 0, false);
            return;
        }
        let idx = col.min(chars.len() - 1);
        let is_word = |c: char| c.is_alphanumeric() || c == '_';
        let target = is_word(chars[idx]);
        let mut s = idx;
        while s > 0 && is_word(chars[s - 1]) == target {
            s -= 1;
        }
        let mut e = idx + 1;
        while e < chars.len() && is_word(chars[e]) == target {
            e += 1;
        }
        self.sel_anchor = Some((l, s));
        self.cursor_line = l;
        self.cursor_col = e;
    }

    pub fn selected_text(&self) -> Option<String> {
        let ((sl, sc), (el, ec)) = self.selection_range()?;
        if sl == el {
            let line = &self.lines[sl];
            let b0 = char_to_byte(line, sc);
            let b1 = char_to_byte(line, ec);
            return Some(line[b0..b1].to_string());
        }
        let mut out = String::new();
        let first = &self.lines[sl];
        out.push_str(&first[char_to_byte(first, sc)..]);
        for mid in &self.lines[sl + 1..el] {
            out.push('\n');
            out.push_str(mid);
        }
        out.push('\n');
        let last = &self.lines[el];
        out.push_str(&last[..char_to_byte(last, ec)]);
        Some(out)
    }

    pub fn delete_selection(&mut self) -> bool {
        self.clamp_cursor();
        let Some(((sl, sc), (el, ec))) = self.selection_range() else {
            return false;
        };
        if sl == el {
            let line = &mut self.lines[sl];
            let b0 = char_to_byte(line, sc);
            let b1 = char_to_byte(line, ec);
            line.replace_range(b0..b1, "");
        } else {
            let prefix = {
                let l = &self.lines[sl];
                l[..char_to_byte(l, sc)].to_string()
            };
            let suffix = {
                let l = &self.lines[el];
                l[char_to_byte(l, ec)..].to_string()
            };
            self.lines.splice(sl..=el, [format!("{prefix}{suffix}")]);
        }
        self.cursor_line = sl;
        self.cursor_col = sc;
        self.sel_anchor = None;
        self.rev = self.rev.wrapping_add(1);
        true
    }

    pub fn cut_selection(&mut self) -> Option<String> {
        let txt = self.selected_text()?;
        self.delete_selection();
        Some(txt)
    }

    pub fn insert_str(&mut self, raw: &str) -> bool {
        let clean = sanitize_multiline_text(raw);
        if clean.is_empty() {
            return false;
        }
        let cur_bytes: usize = self.lines.iter().map(|l| l.len() + 1).sum();
        if cur_bytes + clean.len() > MAX_TEXT_SNIPPET_BYTES {
            return false;
        }
        self.delete_selection();
        self.clamp_cursor();
        let parts: Vec<&str> = clean.split('\n').collect();
        if self.lines.len() + parts.len().saturating_sub(1) > MAX_SNIPPET_LINES {
            return false;
        }
        if parts.len() == 1 {
            let line = &mut self.lines[self.cursor_line];
            let b = char_to_byte(line, self.cursor_col);
            line.insert_str(b, parts[0]);
            self.cursor_col += parts[0].chars().count();
        } else {
            let (prefix, suffix) = {
                let l = &self.lines[self.cursor_line];
                let b = char_to_byte(l, self.cursor_col);
                (l[..b].to_string(), l[b..].to_string())
            };
            let mut new_lines = Vec::with_capacity(parts.len());
            new_lines.push(format!("{prefix}{}", parts[0]));
            for mid in &parts[1..parts.len() - 1] {
                new_lines.push((*mid).to_string());
            }
            let last_part = parts[parts.len() - 1];
            let end_col = last_part.chars().count();
            new_lines.push(format!("{last_part}{suffix}"));
            let target_line = self.cursor_line + parts.len() - 1;
            self.lines
                .splice(self.cursor_line..=self.cursor_line, new_lines);
            self.cursor_line = target_line;
            self.cursor_col = end_col;
        }
        self.rev = self.rev.wrapping_add(1);
        true
    }

    pub fn insert_newline(&mut self) -> bool {
        self.insert_str("\n")
    }

    pub fn backspace(&mut self) -> bool {
        if self.delete_selection() {
            return true;
        }
        self.clamp_cursor();
        if self.cursor_col > 0 {
            let line = &mut self.lines[self.cursor_line];
            let b0 = char_to_byte(line, self.cursor_col - 1);
            let b1 = char_to_byte(line, self.cursor_col);
            line.replace_range(b0..b1, "");
            self.cursor_col -= 1;
            self.rev = self.rev.wrapping_add(1);
            true
        } else if self.cursor_line > 0 {
            let tail = self.lines.remove(self.cursor_line);
            self.cursor_line -= 1;
            self.cursor_col = self.line_len(self.cursor_line);
            self.lines[self.cursor_line].push_str(&tail);
            self.rev = self.rev.wrapping_add(1);
            true
        } else {
            false
        }
    }

    pub fn delete_forward(&mut self) -> bool {
        if self.delete_selection() {
            return true;
        }
        self.clamp_cursor();
        let len = self.line_len(self.cursor_line);
        if self.cursor_col < len {
            let line = &mut self.lines[self.cursor_line];
            let b0 = char_to_byte(line, self.cursor_col);
            let b1 = char_to_byte(line, self.cursor_col + 1);
            line.replace_range(b0..b1, "");
            self.rev = self.rev.wrapping_add(1);
            true
        } else if self.cursor_line + 1 < self.lines.len() {
            let next = self.lines.remove(self.cursor_line + 1);
            self.lines[self.cursor_line].push_str(&next);
            self.rev = self.rev.wrapping_add(1);
            true
        } else {
            false
        }
    }

    pub fn move_left_ext(&mut self, ext: bool) {
        self.clamp_cursor();
        if !ext && let Some((start, _)) = self.selection_range() {
            self.cursor_line = start.0;
            self.cursor_col = start.1;
            self.sel_anchor = None;
            return;
        }
        if ext && self.sel_anchor.is_none() {
            self.sel_anchor = Some((self.cursor_line, self.cursor_col));
        } else if !ext {
            self.sel_anchor = None;
        }
        if self.cursor_col > 0 {
            self.cursor_col -= 1;
        } else if self.cursor_line > 0 {
            self.cursor_line -= 1;
            self.cursor_col = self.line_len(self.cursor_line);
        }
    }

    pub fn move_right_ext(&mut self, ext: bool) {
        self.clamp_cursor();
        if !ext && let Some((_, end)) = self.selection_range() {
            self.cursor_line = end.0;
            self.cursor_col = end.1;
            self.sel_anchor = None;
            return;
        }
        if ext && self.sel_anchor.is_none() {
            self.sel_anchor = Some((self.cursor_line, self.cursor_col));
        } else if !ext {
            self.sel_anchor = None;
        }
        if self.cursor_col < self.line_len(self.cursor_line) {
            self.cursor_col += 1;
        } else if self.cursor_line + 1 < self.lines.len() {
            self.cursor_line += 1;
            self.cursor_col = 0;
        }
    }

    pub fn move_up_ext(&mut self, ext: bool) {
        self.clamp_cursor();
        if ext && self.sel_anchor.is_none() {
            self.sel_anchor = Some((self.cursor_line, self.cursor_col));
        } else if !ext {
            self.sel_anchor = None;
        }
        if self.cursor_line > 0 {
            self.cursor_line -= 1;
            self.cursor_col = self.cursor_col.min(self.line_len(self.cursor_line));
        } else {
            self.cursor_col = 0;
        }
    }

    pub fn move_down_ext(&mut self, ext: bool) {
        self.clamp_cursor();
        if ext && self.sel_anchor.is_none() {
            self.sel_anchor = Some((self.cursor_line, self.cursor_col));
        } else if !ext {
            self.sel_anchor = None;
        }
        if self.cursor_line + 1 < self.lines.len() {
            self.cursor_line += 1;
            self.cursor_col = self.cursor_col.min(self.line_len(self.cursor_line));
        } else {
            self.cursor_col = self.line_len(self.cursor_line);
        }
    }

    pub fn move_home_ext(&mut self, ext: bool) {
        self.set_cursor_ext(self.cursor_line, 0, ext);
    }

    pub fn move_end_ext(&mut self, ext: bool) {
        let len = self.line_len(self.cursor_line);
        self.set_cursor_ext(self.cursor_line, len, ext);
    }
}

fn char_to_byte(s: &str, col: usize) -> usize {
    s.char_indices()
        .nth(col)
        .map_or(s.len(), |(idx, _)| idx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snippet_buffer_selection_cut_paste_and_wrap() {
        let mut buf = SnippetBuffer::new("Hello RenkuOS");
        buf.select_word_at(0, 8);
        assert_eq!(buf.selected_text().as_deref(), Some("RenkuOS"));
        assert_eq!(buf.cut_selection().as_deref(), Some("RenkuOS"));
        assert_eq!(buf.text(), "Hello ");
        assert!(buf.insert_str("Drop\nLine 2"));
        assert_eq!(buf.text(), "Hello Drop\nLine 2");

        let rows = wrap_line_visual_rows(0, "Hello world from RenkuDrop", 12);
        assert!(rows.len() >= 2);
        assert_eq!(rows[0].col_for_display_byte(rows[0].display_byte_for_col(5)), 5);
    }
}
