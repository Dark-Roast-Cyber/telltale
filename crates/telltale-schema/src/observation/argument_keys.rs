//! What a top-level tool argument key says by its name, whatever harness sent
//! the call. Detection reads a call's arguments by these keys, and a call whose
//! arguments are replaced whole keeps the members they name
//! ([`ToolObservation::with_operands_of`](super::ToolObservation::with_operands_of)).

/// Top-level tool argument keys whose value is the command a call runs.
pub fn is_command_argument_key(key: &str) -> bool {
    matches!(key, "command" | "cmd" | "commandLine" | "command_line")
}

/// Top-level tool argument keys whose string values are destination URLs.
pub fn is_url_argument_key(key: &str) -> bool {
    matches!(key, "url" | "uri" | "href" | "endpoint")
}

/// Top-level tool argument keys whose string value names one file.
pub fn is_file_argument_key(key: &str) -> bool {
    matches!(
        key,
        "file_path"
            | "filePath"
            | "path"
            | "notebook_path"
            | "absolute_path"
            | "target_file"
            | "file"
            | "filename"
    )
}

/// Top-level tool argument keys whose values name paths or path patterns.
pub fn is_path_argument_key(key: &str) -> bool {
    matches!(
        key,
        "file_path"
            | "filePath"
            | "path"
            | "paths"
            | "notebook_path"
            | "file"
            | "filename"
            | "target_file"
            | "glob"
            | "pattern"
    )
}
