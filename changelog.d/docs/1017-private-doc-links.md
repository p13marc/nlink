- **Eight links in the public documentation pointed at private items** and
  rendered as plain text on docs.rs: `Error::event_stream_active()` (six
  places; they name `Error::is_event_stream_active` now), the
  `config::plan` module and the `namespace::command` module. The `docs` job
  denies `rustdoc::private_intra_doc_links` (#1017).
