use std::sync::OnceLock;

use regex::Regex;

pub const MAX_LINE_BYTES: usize = 64 * 1024;
pub const MAX_STACKTRACE_BYTES: usize = 32 * 1024;

pub struct MultilineAssembler {
    current_head: Option<String>,
    current_stack: String,
    in_python_traceback: bool,
    stack_truncated: bool,
}

impl Default for MultilineAssembler {
    fn default() -> Self {
        Self::new()
    }
}

impl MultilineAssembler {
    pub fn new() -> Self {
        Self {
            current_head: None,
            current_stack: String::new(),
            in_python_traceback: false,
            stack_truncated: false,
        }
    }

    pub fn push_line(&mut self, raw_line: &str) -> Option<(String, Option<String>)> {
        let cleaned = strip_ansi(raw_line.trim_end_matches(['\r', '\n']));
        let capped = truncate_utf8_bytes(&cleaned, MAX_LINE_BYTES);

        if capped.trim().is_empty() {
            return None;
        }

        if self.current_head.is_some() && self.is_continuation(&capped) {
            if is_python_traceback_start(&capped) {
                self.in_python_traceback = true;
            }
            self.append_stack(&capped);
            if is_python_exception_summary(&capped) {
                self.in_python_traceback = false;
            }
            return None;
        }

        let emitted = self.flush();
        self.in_python_traceback = is_python_traceback_start(&capped);
        self.current_head = Some(capped);
        emitted
    }

    pub fn flush(&mut self) -> Option<(String, Option<String>)> {
        let head = self.current_head.take()?;
        let stack = if self.current_stack.is_empty() {
            None
        } else {
            let mut s = std::mem::take(&mut self.current_stack);
            if self.stack_truncated {
                s.push_str("\n...[stacktrace truncated]");
            }
            Some(s)
        };
        self.in_python_traceback = false;
        self.stack_truncated = false;
        Some((head, stack))
    }

    fn is_continuation(&self, line: &str) -> bool {
        if self.in_python_traceback {
            if line.starts_with(' ')
                || line.starts_with('\t')
                || is_python_exception_summary(line)
                || line.starts_with("During handling of the above exception")
                || line.starts_with("The above exception was the direct cause")
            {
                return true;
            }
            return false;
        }

        if line.starts_with('\t') || line.starts_with("  ") {
            let trimmed = line.trim_start();
            // Avoid accidentally merging a fresh JSON log line or ISO-timestamped log line
            if trimmed.starts_with('{') && trimmed.ends_with('}') {
                return false;
            }
            if starts_with_iso_timestamp(trimmed) {
                return false;
            }
            return true;
        }

        let trimmed = line.trim_start();
        if trimmed.starts_with("Caused by:")
            || trimmed.starts_with("stack backtrace:")
            || trimmed.starts_with("note: run with `RUST_BACKTRACE")
            || trimmed.starts_with("goroutine ")
            || trimmed.starts_with("Traceback (most recent call last):")
        {
            return true;
        }

        if go_frame_regex().is_match(trimmed) || node_frame_regex().is_match(trimmed) {
            return true;
        }

        false
    }

    fn append_stack(&mut self, line: &str) {
        if self.stack_truncated {
            return;
        }
        let needed = if self.current_stack.is_empty() {
            line.len()
        } else {
            line.len() + 1
        };
        if self.current_stack.len() + needed > MAX_STACKTRACE_BYTES {
            let remaining = MAX_STACKTRACE_BYTES.saturating_sub(self.current_stack.len() + 1);
            if remaining > 0 {
                if !self.current_stack.is_empty() {
                    self.current_stack.push('\n');
                }
                self.current_stack
                    .push_str(&truncate_utf8_bytes(line, remaining));
            }
            self.stack_truncated = true;
            return;
        }
        if !self.current_stack.is_empty() {
            self.current_stack.push('\n');
        }
        self.current_stack.push_str(line);
    }
}

pub fn strip_ansi(input: &str) -> String {
    if !input.contains('\x1b') {
        return input.to_string();
    }
    ansi_regex().replace_all(input, "").into_owned()
}

pub fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn is_python_traceback_start(line: &str) -> bool {
    line.contains("Traceback (most recent call last):")
}

fn is_python_exception_summary(line: &str) -> bool {
    py_exception_regex().is_match(line)
}

fn starts_with_iso_timestamp(line: &str) -> bool {
    iso_prefix_regex().is_match(line)
}

fn ansi_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\x1b\[[0-9;]*[a-zA-Z]").expect("valid ansi regex"))
}

fn node_frame_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^at\s+\S+").expect("valid node frame regex"))
}

fn go_frame_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\.go:\d+").expect("valid go frame regex"))
}

fn py_exception_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Interrupt|Exit|Warning)(?::|$)")
            .expect("valid py exception regex")
    })
}

fn iso_prefix_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}").expect("valid iso prefix regex")
    })
}
