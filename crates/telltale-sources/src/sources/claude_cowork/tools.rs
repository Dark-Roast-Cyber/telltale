//! Claude Cowork's built-in tools: those of Claude Code, which it runs, and the
//! two it serves itself. See `tool_operation` for how a table is read.

use telltale_schema::observation::ToolKind::{Shell, Web};

use crate::sources::claude;
use crate::tool_operation::ToolSpec;

/// When Claude Code runs on the host, the app turns its `Bash` and `WebFetch` off
/// and offers these in their place, which run in the virtual machine.
const SERVED: [ToolSpec; 2] = [
    ToolSpec::new("mcp__workspace__bash", Shell)
        .commands(&["command"])
        .session_text(&["command"])
        .own_server(),
    ToolSpec::new("mcp__workspace__web_fetch", Web)
        .urls(&["url"])
        .own_server(),
];

const COUNT: usize = claude::tools::TOOLS.len();

pub(crate) const TOOLS: &[ToolSpec] = &{
    let mut tools = [SERVED[0]; COUNT + SERVED.len()];
    let mut at = 0;
    while at < COUNT {
        tools[at] = claude::tools::TOOLS[at];
        at += 1;
    }
    while at < tools.len() {
        tools[at] = SERVED[at - COUNT];
        at += 1;
    }
    tools
};
