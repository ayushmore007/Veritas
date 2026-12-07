# Third-Party Notices

Record any code copied from external repositories here (required by LICENSE terms).

| Component | Source | License | Files | Phase |
|-----------|--------|---------|-------|-------|
| Fraunces typeface | github.com/undercasetype/Fraunces (via google/fonts and `@fontsource-variable/fraunces`) | SIL Open Font License 1.1 | `android/app/src/main/res/font/fraunces.ttf`; web font bundled by the site build | App and website |
| Website UI components (text-animate, dot-pattern, expandable-screen, organic-button, sidebar-news, interactive-hover-button, expandable, shift-card, card) and widgets (StepWidget, CoverPopup, TreeMenu, CommandSearch, DotBackdrop) | Copied from Samanvay (github.com/SlothDevs-SIH/Samanvay, same author), which vendored the `components/ui` files from public component registries | Samanvay has no LICENSE file and does not record which registry each `components/ui` file came from. **Confirm each file's original licence before publishing the site beyond this project.** | `web/app/src/components/` | Website |

Before adding a row: run `python scripts/check_repo_license.py <path>` and cite it in the paper (`docs/paper/veritas-draft.md` §9).
