"""Say once that `docs/trust/` has not been generated, instead of 17 times.

`docs/trust/` holds the PiZeLi section. It is NOT in this repository: it
is copied from the sibling `nazelo-trust` by `scripts/build-docs.sh`, and it is
gitignored, because a section published from two places drifts between them.

The nav names those pages. So a plain `mkdocs build --strict` — which is what
anyone reaches for, and what the contributing guide's own reader will type —
aborts with seventeen warnings of the form:

    A reference to 'trust/INSTALL.md' is included in the 'nav' configuration,
    which is not found in the documentation files.

Seventeen of those read as seventeen broken links in this repository. Not one of
them says the section is generated, names the script that generates it, or
mentions the sibling. The build was correct to fail and told the reader nothing
about why.

This says it, once, before mkdocs starts walking the nav. When `docs/trust/` is
there — CI, or anyone who ran the script — it does nothing at all.
"""

from __future__ import annotations

import os

_SECTION = "trust"
_SCRIPT = "scripts/build-docs.sh"


def on_config(config, **_kwargs):
    """Abort early, with the one sentence that resolves it."""
    docs_dir = config["docs_dir"]
    if os.path.isdir(os.path.join(docs_dir, _SECTION)):
        # Add the renamed release's entry only when the sibling already contains
        # it. The naZelo docs update is safe to deploy before PiZeLi's release;
        # every subsequent independent build then includes the new notes.
        if os.path.isfile(os.path.join(docs_dir, _SECTION, "RELEASE-NOTES-0.1.1.md")):
            for section in config.get("nav", []):
                if isinstance(section, dict) and "PiZeLi" in section:
                    pages = section["PiZeLi"]
                    item = {"Release notes 0.1.1": "trust/RELEASE-NOTES-0.1.1.md"}
                    if item not in pages:
                        pages.insert(len(pages) - 1, item)
        return config

    # Only complain if the nav actually asks for it — a future build that drops
    # the section should not be held to it.
    if _SECTION not in str(config.get("nav", "")):
        return config

    raise SystemExit(
        f"docs/{_SECTION}/ is not here, and the nav publishes it.\n"
        "\n"
        f"That section is generated: {_SCRIPT} copies it from the sibling\n"
        "`nazelo-trust` repository, and it is gitignored so one section is not\n"
        "published from two places. Running mkdocs directly skips that step, and\n"
        "mkdocs then reports every page of the section as a broken nav entry —\n"
        "seventeen warnings that look like seventeen faults in this repository.\n"
        "\n"
        "Build it the way CI does:\n"
        f"    ./{_SCRIPT}\n"
        "\n"
        "It needs `nazelo-trust` checked out beside this repository (or under\n"
        "`_sibling/`), and it fails loudly if the sibling is absent — a site\n"
        "published with a section quietly missing is the outcome to refuse."
    )
