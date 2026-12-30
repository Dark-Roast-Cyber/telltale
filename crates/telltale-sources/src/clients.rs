//! Supported acquisition-source registry and compatibility discovery descriptors.
//!
//! The independent tool inventory is not an acquisition or detection registry.

use std::borrow::Cow;

use telltale_schema::clients::ClientId;

pub use telltale_discover::clients::{
    ClientDef, ClientSourceDef, PathRoot, Relocation, SourcePattern,
};

pub fn supported_clients() -> &'static [ClientDef] {
    crate::sources::registry::builtin_client_defs()
}

/// Clients whose support is experimental. Nothing discovers, watches or reads
/// their stores unless the caller names them; see [`selected_registry`].
pub fn experimental_clients() -> &'static [ClientDef] {
    crate::sources::registry::experimental_client_defs()
}

/// The definition of a supported or experimental client.
pub fn client_def(id: ClientId) -> Option<&'static ClientDef> {
    supported_clients()
        .iter()
        .chain(experimental_clients())
        .find(|client| client.id == id)
}

/// The registry a selection of clients is looked up in: the supported clients,
/// and each experimental client that `clients` names. Naming one is the opt-in,
/// so an empty selection, which means every client, has none.
pub fn selected_registry(clients: &[ClientId]) -> Cow<'static, [ClientDef]> {
    let named = |client: &&ClientDef| clients.contains(&client.id);
    let mut experimental = experimental_clients().iter().filter(named).peekable();
    if experimental.peek().is_none() {
        return Cow::Borrowed(supported_clients());
    }
    Cow::Owned(
        supported_clients()
            .iter()
            .chain(experimental)
            .copied()
            .collect(),
    )
}
