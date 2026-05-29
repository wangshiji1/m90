use regex::Regex;
use std::io::BufRead;
use std::sync::LazyLock;

static STACK_TRACE_START_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?ix)
        ^(?:
            \d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}.*\b(?:Exception|Error|FATAL|SEVERE)\b
            |
            \w+(?:\.\w+)*Exception:
            |
            java\.lang\.\w+Exception
            |
            javax\.\w+Exception
            |
            org\.\w+Exception
            |
            com\.\w+Exception
            |
            Traceback\s+\(most\s+recent\s+call\s+last\)
            |
            \s*at\s+[\w\.<>$]+\([\w\.]+:\d+\)
            |
            \s*File\s+"[^"]+",\s+line\s+\d+
        )"#
    ).unwrap()
});

static CONTINUATION_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?x)
        ^(?:
            \s+at\s+[\w\.<>$]+\([\w\.]+:\d+\)
            |
            \s*Caused\s+by:\s*\w+(?:\.\w+)*(?:Exception|Error)
            |
            \s+\.{3}\s+\d+\s+more
            |
            \s*File\s+"[^"]+",\s+line\s+\d+
            |
            \s*File\s+"[^"]+",\s+line\s+\d+,\s+in\s+
            |
            \s+\^
            |
            \s*SyntaxError
            |
            \s*IndentationError
            |
            \s*TabError
            |
            \s*\w+Error:
            |
            \s*\w+Exception:
            |
            \s*\-\-\>
            |
            ^\s*raise\s+
            |
            ^\s*Traceback\s+\(most\s+recent\s+call\s+last\)
            |
            ^\s*Caused\s+by:
        )"#
    ).unwrap()
});

static TIMESTAMP_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(?:
            \d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}
            |
            \d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}
            |
            \d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}
            |
            \[?\d{6}\s+\d{2}:\d{2}:\d{2}\]?
        )"#
    ).unwrap()
});

pub struct MultiLineReader<R> {
    reader: R,
    buffer: String,
    current_entry: Option<String>,
    max_stack_lines: usize,
    line_count: usize,
}

impl<R: BufRead> MultiLineReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            buffer: String::with_capacity(4096),
            current_entry: None,
            max_stack_lines: 200,
            line_count: 0,
        }
    }

    pub fn with_max_stack_lines(mut self, max: usize) -> Self {
        self.max_stack_lines = max;
        self
    }

    pub fn next_line(&mut self) -> anyhow::Result<Option<String>> {
        loop {
            self.buffer.clear();
            let bytes_read = self.reader.read_line(&mut self.buffer)?;

            if bytes_read == 0 {
                if let Some(entry) = self.current_entry.take() {
                    return Ok(Some(entry));
                }
                return Ok(None);
            }

            let line = self.buffer.trim_end_matches(|c| c == '\n' || c == '\r').to_string();
            self.line_count += 1;

            if self.current_entry.is_none() {
                if self.is_start_of_new_entry(&line) {
                    self.current_entry = Some(line);
                } else {
                    return Ok(Some(line));
                }
            } else {
                if self.is_continuation_line(&line) {
                    if let Some(ref mut entry) = self.current_entry {
                        entry.push('\n');
                        entry.push_str(&line);

                        if entry.lines().count() >= self.max_stack_lines {
                            return Ok(self.current_entry.take());
                        }
                    }
                } else if self.is_start_of_new_entry(&line) {
                    let result = self.current_entry.take();
                    self.current_entry = Some(line);
                    return Ok(result);
                } else {
                    let result = self.current_entry.take();
                    return Ok(result);
                }
            }
        }
    }

    fn is_start_of_new_entry(&self, line: &str) -> bool {
        if line.trim().is_empty() {
            return false;
        }

        if TIMESTAMP_LINE_RE.is_match(line) {
            return true;
        }

        if self.current_entry.is_none() && STACK_TRACE_START_RE.is_match(line) {
            return true;
        }

        false
    }

    fn is_continuation_line(&self, line: &str) -> bool {
        if line.trim().is_empty() {
            return true;
        }

        if CONTINUATION_LINE_RE.is_match(line) {
            return true;
        }

        if self.current_entry.is_some() && STACK_TRACE_START_RE.is_match(line) {
            return true;
        }

        if let Some(ref current) = self.current_entry {
            let lower = current.to_lowercase();
            if lower.contains("exception") || lower.contains("error") || lower.contains("traceback") 
                || lower.contains(" fatal") || lower.contains(" severe") || current.contains("ERROR") {
                if line.starts_with('\t') || line.starts_with("    ") || line.starts_with("  ") || line.starts_with("...") {
                    return true;
                }
                if line.contains("Exception") || line.contains("Error:") || line.contains("Caused by") {
                    return true;
                }
            }
        }

        false
    }
}

pub fn aggregate_stack_traces(lines: &[String]) -> Vec<String> {
    let mut result = Vec::new();
    let mut current_stack: Option<Vec<String>> = None;
    let mut stack_line_count = 0;
    const MAX_STACK_LINES: usize = 200;

    for line in lines {
        let is_stack_start = STACK_TRACE_START_RE.is_match(line);
        let is_continuation = CONTINUATION_LINE_RE.is_match(line);

        if let Some(ref mut stack) = current_stack {
            if is_continuation && stack_line_count < MAX_STACK_LINES {
                stack.push(line.clone());
                stack_line_count += 1;
            } else if is_stack_start || TIMESTAMP_LINE_RE.is_match(line) {
                result.push(stack.join("\n"));
                if is_stack_start {
                    current_stack = Some(vec![line.clone()]);
                    stack_line_count = 1;
                } else {
                    current_stack = None;
                    result.push(line.clone());
                    stack_line_count = 0;
                }
            } else {
                result.push(stack.join("\n"));
                current_stack = None;
                result.push(line.clone());
                stack_line_count = 0;
            }
        } else if is_stack_start {
            current_stack = Some(vec![line.clone()]);
            stack_line_count = 1;
        } else {
            result.push(line.clone());
        }
    }

    if let Some(stack) = current_stack {
        result.push(stack.join("\n"));
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_java_stack_trace_aggregation() {
        let lines = vec![
            "2026-05-28 10:05:23 ERROR Service - NullPointerException occurred".to_string(),
            "    at com.example.Service.doWork(Service.java:123)".to_string(),
            "    at com.example.Service.process(Service.java:456)".to_string(),
            "    ... 10 more".to_string(),
            "2026-05-28 10:05:24 INFO Service - Operation completed".to_string(),
        ];

        let aggregated = aggregate_stack_traces(&lines);
        assert_eq!(aggregated.len(), 2);
        assert!(aggregated[0].contains("NullPointerException"));
        assert!(aggregated[0].contains("doWork"));
        assert!(aggregated[0].contains("process"));
        assert!(aggregated[1].contains("Operation completed"));
    }

    #[test]
    fn test_python_stack_trace_aggregation() {
        let lines = vec![
            "2026-05-28 10:05:23 ERROR - Request failed".to_string(),
            "Traceback (most recent call last):".to_string(),
            "  File \"app.py\", line 123, in handle_request".to_string(),
            "    result = process_data(data)".to_string(),
            "  File \"app.py\", line 456, in process_data".to_string(),
            "    raise ValueError(\"Invalid data\")".to_string(),
            "ValueError: Invalid data".to_string(),
            "2026-05-28 10:05:24 INFO - Next request".to_string(),
        ];

        let aggregated = aggregate_stack_traces(&lines);
        assert_eq!(aggregated.len(), 2);
        assert!(aggregated[0].contains("Traceback"));
        assert!(aggregated[0].contains("ValueError"));
        assert!(aggregated[1].contains("Next request"));
    }
}
