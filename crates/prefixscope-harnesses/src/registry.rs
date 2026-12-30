use crate::{ClaudeCodeAdapter, CodexAdapter, OpenCodeAdapter, RawTraceAdapter, TraceAdapter};

/// Registry holding available `TraceAdapter` implementations.
#[derive(Default)]
pub struct AdapterRegistry {
    adapters: Vec<Box<dyn TraceAdapter>>,
}

impl AdapterRegistry {
    /// Creates an empty adapter registry.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Creates the built-in registry with all 4 trace adapters (`prefixscope-jsonl`,
    /// `claude-code`, `codex`, and `opencode`).
    #[must_use]
    pub fn default_registry() -> Self {
        let mut reg = Self::empty();
        reg.register(Box::new(RawTraceAdapter));
        reg.register(Box::new(ClaudeCodeAdapter));
        reg.register(Box::new(CodexAdapter));
        reg.register(Box::new(OpenCodeAdapter));
        reg
    }

    /// Registers an additional trace adapter.
    pub fn register(&mut self, adapter: Box<dyn TraceAdapter>) {
        self.adapters.push(adapter);
    }

    /// Detects the first adapter capable of parsing `first_line`.
    #[must_use]
    pub fn detect(&self, first_line: &str) -> Option<&dyn TraceAdapter> {
        self.adapters
            .iter()
            .find(|a| a.can_parse(first_line))
            .map(Box::as_ref)
    }

    /// Looks up a registered adapter by id.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&dyn TraceAdapter> {
        self.adapters
            .iter()
            .find(|a| a.id().eq_ignore_ascii_case(id))
            .map(Box::as_ref)
    }

    /// Lists all registered adapter identifiers.
    #[must_use]
    pub fn ids(&self) -> Vec<&'static str> {
        self.adapters.iter().map(|a| a.id()).collect()
    }
}
