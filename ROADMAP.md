# Roadmap


## CI integration
- [x] Add text (no UI) to scan output formats
- [ ] Add markdown (no UI) to scan output formats

## Publishing

- [x] Write README.md
    - [ ] Describe better the current rulesets and what's yet to do
- [x] Warn when a newer release of octoscanner is available (interactive runs only)
- [ ] Publish first release

## Rules generation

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
    - [x] Python stdlib: usages of removed python standard lib features
    - [x] Terminal: plugin using old "Send" and "Recv" as terminal prefixes instead of the new ">>>" and "<<<"
- [x] Deprecation
    - [x] Templates: plugin using templates without prefix (legacy template loader)
    - [x] JS: usage of deprecated global variables or deprecated viewmodels
    - [x] Python stdlib: usages of deprecated python standard lib features
- [x] Quality
    - [x] Packaging: plugin still not using `pyproject.toml`, metadata issues, etc
    - [x] Hooks: softwareupdate hook not implemented or misconfigured, hooks not accepting `*args`/`**kwargs`
    - [x] Unused boilerplates from the cookiecutter template
    - [x] External resources: plugin including/calling external resources
    - [x] Plugins blocking `on_event`, `on_startup`, comm protocol hooks, etc (e.g., by sending HTTP requests without `timeout`)
    - [x] Workarounds: plugin monkeypatching or using OctoPrint's internals instead of the hooks/mixins/features OctoPrint provides
    - [x] JS API: URLs ignoring OctoPrint's base URL, requests not using OctoPrint's JavaScript client
    - [x] External commands: plugin running commands with `sudo` or installing packages at runtime

### Automatically generated rules

- [ ] Settings
    - [ ] Deprecation: access to deprecated setting paths (paths removed which still have a compatibility overlay)
        - [x] Python
            - [x] Access to removed global setting paths which still have a compatibility overlay (e.g. `global_get(["serial", ...])`, etc)
            - [x] Move rules from deprecation to breaking when deprecated things get removed in later versions
        - [ ] JS
            - [ ] Access to removed global setting paths which still have a compatibility overlay
            - [ ] Move rules from deprecation to breaking when deprecated things get removed in later versions
    - [ ] Breaking: access to removed setting paths, e.g. `["serial", ...]`
        - [ ] Python
            - [x] Access to removed global setting paths (e.g. `global_set(["serial", ...])`, etc)
            - [ ] Access to removed built-in plugins setting paths (e.g., under `global_get(["plugins"])`)
        - [ ] JS

- [ ] HTTP APIs
    - [ ] Deprecation: call to deprecated HTTP APIs, e.g. `POST /api/system`
        - [ ] Python
            - [ ] Move rules from deprecation to breaking when deprecated things get removed in later versions
        - [ ] JS
            - [ ] Move rules from deprecation to breaking when deprecated things get removed in later versions
    - [ ] Breaking: call to removed HTTP APIs, e.g. `/api/logs/*`, `/api/users/*`, `/api/plugin/pluginmanager`
        - [ ] Python
        - [ ] JS

- [ ] Frontend changes
    - [ ] Deprecation: JS usage of any deprecated function (notice that there are many different ways to deprecated things in OctoPrint).
        Check to detect at least:
        - `SlicingViewModel.gcodeFilename`
        - `OctoPrintClient.access.users.update(admin=)`
        - `OctoPrintClient.printer.{issueSdCommand,getSdState,initSd,releaseSd,refreshSd}`
        - `AccessViewModel.isCurrentUser`
        - `FilesViewModel.{initSdCard,releaseSdCard,refreshSdFiles}`
        - `OctoPrintClient.plugins.appkeys.revokeKey`
        - Usage of `SettingsViewModel.users`
    - [ ] Breaking: JS usage of removed things
        - [ ] Diff between OctoPrint versions to generate all JavaScript removal rules. Perhaps use jsdoc and diff the longnames.
            Check to detect at least:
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
        - [ ] Detect usage of removed viewmodels (e.g. `usersViewModel`) (e.g., if a plugin pushes it to `OCTOPRINT_VIEWMODELS`)
        - [ ] Also diff the global variables defined by the inline scripts of OctoPrint's templates (e.g. `BASEURL` in
            `initscript.jinja2`), which jsdoc on the static JS files doesn't see. When OctoPrint removes `UI_API_KEY`,
            drop the handcrafted deprecation rule for it (`deprecation/js_globals.yaml`)
    - [ ] Breaking: Jinja usage of removed viewmodels or deprecated/removed viewmodel members,
            e.g. `bedlevelvisualizer_tab.jinja2` uses the removed `settingsViewModel.webcam_rotate90()`
    - [ ] Breaking: JS, CSS or Jinja usage of DOM element ids removed from OctoPrint's templates
        - [ ] Diff the element ids of OctoPrint's templates between versions to generate the rules (`breaking/dom_ids.yaml`)
            Check to detect at least:
            - `#job_progressBar`
            - `#gcode_upload_sd`

- [x] Python symbols
    - [x] Deprecation: plugin using deprecated functions
    - [x] Breaking
        - [x] Import classes/modules path changes
        - [x] Class/method/attribute renames (both private and non-private)
        - [x] Signature changes

- [x] Python compatibility
    - [x] Breaking: plugin not supporting python version ranges supported by OctoPrint

- [x] Control properties
    - [x] Deprecation: plugin using deprecated control properties
    - [x] Breaking: plugin using removed control properties
    - [x] Quality: plugin using unknown control properties

- [x] Hooks
    - [x] Breaking: plugin using hooks removed, or not supporting all the hook arguments

- [ ] Generate and manually review/fix/improve all rules
- [ ] Check if all rule texts are well written or can be improved

## Advanced scanning

- [ ] Semgrep security / Snyk scan + other code quality scanners?
- [ ] Detect plugins using libraries without declaring them as dependencies
      or detect OctoPrint dependencies removed between versions
- [ ] Detect syntax errors / pycheck / linting suggestions

## GitHub Integration

- [ ] GitHub issue creation from scan results
- [ ] Batch issue creation across multiple plugin repos
- [ ] Dry-run mode

## Tests

- [ ] Intensive manual testing against real plugins
- [ ] Unit tests
- [ ] Rules tests (with sample plugins)
