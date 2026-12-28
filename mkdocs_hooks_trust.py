"""Say once that `docs/trust/` has not been generated, instead of 17 times.

`docs/trust/` holds the PiZeLi section. It is NOT in this repository: it
is copied from the sibling `pizeli` by `scripts/build-docs.sh`, and it is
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
from pathlib import Path

_SECTION = "trust"
_SCRIPT = "scripts/build-docs.sh"


def on_config(config, **_kwargs):
    """Abort early, with the one sentence that resolves it."""
    docs_dir = config["docs_dir"]
    if os.path.isdir(os.path.join(docs_dir, _SECTION)):
        # Every PiZeLi release note that is actually in the copied sibling
        # must have a nav entry, including future releases.
        notes = []
        for path in Path(docs_dir, _SECTION).glob("RELEASE-NOTES-*.md"):
            version = path.stem.removeprefix("RELEASE-NOTES-")
            try:
                key = tuple(map(int, version.split(".")))
            except ValueError:
                continue
            notes.append((key, version, path.name))
        for section in config.get("nav", []):
            if isinstance(section, dict) and "PiZeLi" in section:
                pages = section["PiZeLi"]
                insert_at = next(
                    (i for i, page in enumerate(pages)
                     if isinstance(page, dict) and any(
                         str(value).startswith("trust/RELEASE-NOTES-")
                         for value in page.values())),
                    len(pages),
                )
                pages[:] = [
                    page for page in pages
                    if not (isinstance(page, dict) and any(
                        str(value).startswith("trust/RELEASE-NOTES-")
                        for value in page.values()))
                ]
                for _, version, filename in sorted(notes, reverse=True):
                    pages.insert(insert_at, {f"Release notes {version}": f"trust/{filename}"})
                    insert_at += 1
        return config

    # Only complain if the nav actually asks for it — a future build that drops
    # the section should not be held to it.
    if _SECTION not in str(config.get("nav", "")):
        return config

    raise SystemExit(
        f"docs/{_SECTION}/ is not here, and the nav publishes it.\n"
        "\n"
        f"That section is generated: {_SCRIPT} copies it from the sibling\n"
        "`pizeli` repository, and it is gitignored so one section is not\n"
        "published from two places. Running mkdocs directly skips that step, and\n"
        "mkdocs then reports every page of the section as a broken nav entry —\n"
        "seventeen warnings that look like seventeen faults in this repository.\n"
        "\n"
        "Build it the way CI does:\n"
        f"    ./{_SCRIPT}\n"
        "\n"
        "It needs `pizeli` checked out beside this repository (or under\n"
        "`_sibling/`), and it fails loudly if the sibling is absent — a site\n"
        "published with a section quietly missing is the outcome to refuse."
    )
