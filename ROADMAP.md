# Roadmap

## CI integration

- [x] Add text (no UI) to scan output formats
- [x] Add markdown (no UI) to scan output formats
- [ ] Include a practical example of how to implement Actions/CI

## Publishing

- [x] Write README.md
    - [x] Better describe the current rulesets and what's left to do
    - [ ] Update asciinema demos
- [x] Warn when a newer release of octoscanner is available (interactive runs only)
- [ ] Publish first release

## Rule generation

### Handcrafted rules

- [x] Security
    - [x] HTTP API
        - [x] Endpoints without authentication or CSRF protection
        - [x] Endpoints that change state on GET requests, thus vulnerable to CSRF attacks
        - [x] Endpoints that change state without checking the user's permissions
    - [x] XSS: template autoescape disabled, PNotify injections, Knockout HTML bindings
    - [x] External resources: plugin making requests to external resources without encryption
- [x] Breaking
    - [x] Packaging: plugin not declaring an OctoPrint plugin entry-point
    - [x] Python stdlib: uses of removed Python standard library features
    - [x] Terminal: plugin using old "Send" and "Recv" as terminal prefixes instead of the new ">>>" and "<<<"
- [x] Deprecation
    - [x] Templates: plugin using templates without a prefix (legacy template loader)
    - [x] JS: usage of deprecated global variables or deprecated viewmodels
    - [x] Python stdlib: uses of deprecated Python standard library features
- [x] Quality
    - [x] Packaging: plugin still not using `pyproject.toml`, metadata issues, etc.
    - [x] Hooks: softwareupdate hook not implemented or misconfigured, hooks not accepting `*args`/`**kwargs`
    - [x] Unused boilerplate from the cookiecutter template
    - [x] External resources: plugin including/calling external resources
    - [x] Plugins blocking `on_event`, `on_startup`, comm protocol hooks, etc. (e.g. by sending HTTP requests without a `timeout`)
    - [x] Workarounds: plugin monkeypatching or using OctoPrint's internals instead of the hooks/mixins/features OctoPrint provides
    - [x] JS API: URLs ignoring OctoPrint's base URL, requests not using OctoPrint's JavaScript client
    - [x] External commands: plugin running commands with `sudo` or installing packages at runtime

### Automatically generated rules

- [ ] Settings
    - [ ] Deprecation: access to deprecated setting paths (removed paths that still have a compatibility overlay)
        - [x] Python
            - [x] Access to removed global setting paths that still have a compatibility overlay (e.g. `global_get(["serial", ...])`)
            - [x] Move rules from deprecation to breaking when deprecated things get removed in later versions
        - [ ] JS
            - [ ] Access to removed global setting paths that still have a compatibility overlay
            - [ ] Move rules from deprecation to breaking when deprecated things get removed in later versions
    - [ ] Breaking: access to removed setting paths, e.g. `["serial", ...]`
        - [ ] Python
            - [x] Access to removed global setting paths (e.g. `global_set(["serial", ...])`)
            - [ ] Access to removed setting paths of built-in plugins (e.g. under `global_get(["plugins"])`)
        - [ ] JS

- [ ] HTTP APIs
    - [ ] Deprecation: calls to deprecated HTTP APIs, e.g. `POST /api/system`
        - [ ] Python
            - [ ] Move rules from deprecation to breaking when deprecated things get removed in later versions
        - [ ] JS
            - [ ] Move rules from deprecation to breaking when deprecated things get removed in later versions
    - [ ] Breaking: calls to removed HTTP APIs, e.g. `/api/logs/*`, `/api/users/*`, `/api/plugin/pluginmanager`
        - [ ] Python
        - [ ] JS

- [ ] Frontend changes
    - [x] Deprecation: JS usage of any deprecated function
    - [ ] Breaking: JS usage of removed things
        - [ ] Diff between OctoPrint versions to generate all JavaScript removal rules. Perhaps use jsdoc and diff the longnames.
            Make sure to detect at least:
            - `usersViewModel` -> `accessViewModel.users`
            - `FilesViewModel.requestData(focus, switchToPath, force)` signature change
            - `FilesViewModel.fromResponse` signature change
            - `SettingsViewModel.requestData(callback)` signature change
            - `onWizardTabChange` -> `onBeforeWizardTabChange`
            - `OctoPrintClient.logs` -> `OctoPrintClient.plugins.logging`
            - `OctoPrintClient.users` -> `OctoPrintClient.access.users`
            - `OctoPrintClient.getRequestHeaders` signature change
            - `OctoPrintClient.deprecatedMethod` removed
            - `OctoPrintClient.deprecatedVariable` signature change
        - [ ] Detect usage of removed viewmodels such as `usersViewModel` (e.g. if a plugin pushes it to `OCTOPRINT_VIEWMODELS`)
        - [ ] Also diff the global variables defined by the inline scripts of OctoPrint's templates (e.g. `BASEURL` in
            `initscript.jinja2`), which jsdoc on the static JS files doesn't see. When OctoPrint removes `UI_API_KEY`,
            drop the handcrafted deprecation rule for it (`deprecation/js_globals.yaml`)
    - [ ] Breaking: Jinja usage of removed viewmodels or deprecated/removed viewmodel members,
            e.g. `bedlevelvisualizer_tab.jinja2` uses the removed `settingsViewModel.webcam_rotate90()`
    - [ ] Breaking: JS, CSS or Jinja usage of DOM element ids removed from OctoPrint's templates
        - [ ] Diff the element ids of OctoPrint's templates between versions to generate the rules (`breaking/dom_ids.yaml`)
            Make sure to detect at least:
            - `#job_progressBar`
            - `#gcode_upload_sd`

- [x] Python symbols
    - [x] Deprecation: plugin using deprecated functions
    - [x] Breaking
        - [x] Import path changes of classes/modules
        - [x] Class/method/attribute renames (both private and non-private)
        - [x] Signature changes

- [x] Python compatibility
    - [x] Breaking: plugin not supporting the Python version ranges supported by OctoPrint

- [x] Control properties
    - [x] Deprecation: plugin using deprecated control properties
    - [x] Breaking: plugin using removed control properties
    - [x] Quality: plugin using unknown control properties

- [x] Hooks
    - [x] Breaking: plugin using removed hooks, or not supporting all the hook arguments

- [ ] Generate and manually review/fix/improve all rules
- [ ] Check if all rule texts are well written or can be improved
- [ ] Review all rules against the engines' limits
    - [ ] Check for PCRE limits, skipped files over 1 MB, and files or rules that time out or aren't analyzed, also on plausible
        files that aren't in the current plugins corpus
    - [ ] Optimize scan times
    - [ ] Check whether the workarounds and complexity added to the rules, mostly to handle the engines' limits or to speed up
        scans, are the right and documented way to do it, or whether engine flags, settings or parameters would be simpler or more
        correct. Read the Semgrep/Opengrep docs, and their source code if needed

## Advanced scanning

- [ ] Semgrep security / Snyk scan + other code quality scanners?
- [ ] Detect plugins using libraries without declaring them as dependencies
      or detect OctoPrint dependencies removed between versions
- [ ] Detect syntax errors / pycheck / linting suggestions

## GitHub integration

- [ ] GitHub issue creation from scan results
- [ ] Batch issue creation across multiple plugin repos
- [ ] Dry-run mode

## Tests

- [ ] Intensive manual testing against real plugins
- [ ] Unit tests
- [ ] Rule tests (with sample plugins)
