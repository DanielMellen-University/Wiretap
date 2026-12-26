# Development

The codebase is plain C11 with no third-party dependencies. A few conventions keep it that way:

- Warnings are errors. MSVC builds with `/W4 /WX`; other compilers use `-Wall -Wextra -Wpedantic -Werror`.
- New behavior needs a test. Prefer synthetic fixtures over anything that needs a real interface or elevated permission.
- Keep the metadata-first rule: live rows come from headers only, and application fields are read only in the saved view against the existing allowlist.
- Respect the fixed bounds on packet size, scan length, kept rows, and capture time. If a change needs a bigger bound, say why in the pull request.
- Platform code stays behind the shared interfaces in `live.h` and `interfaces.h`, so Linux and Windows keep building from the same tree.

`BACKLOG.md` tracks planned work. Please keep pull requests focused on one backlog item where possible.
