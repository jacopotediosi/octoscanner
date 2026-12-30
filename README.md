# Octoscanner

A static analysis tool for OctoPrint plugins. Detects usage of features deprecated or removed between OctoPrint versions, security issues, and common bad practices.

It is meant to help maintainers and plugin developers quickly find issues in plugin code, but it does not replace human review, which must always take place.

> [!WARNING]
> **Limitations**
>
> Static scanners are inherently imperfect: both false positives and false negatives are possible. You should therefore still consult OctoPrint's changelogs, the official [OctoPrint 2.0.0 migration guide](https://docs.octoprint.org/en/dev/plugins/migration_2_0_0.html) and the [deprecations documentation](https://docs.octoprint.org/en/dev/plugins/deprecations.html).
>
> This tool is also still an early version and does not yet detect everything it should. The status of the implemented rules is tracked in [ROADMAP.md](ROADMAP.md).

> [!NOTE]
> **AI-usage disclaimer**
>
> Part of the rule generator's code was inevitably written with the help of AI. It deals with complex problems (e.g. parsing OctoPrint's JavaScript code to extract its deprecations) that would otherwise have taken me months, time I would rather spend on other tasks to improve the OctoPrint plugin ecosystem.
>
> Still, this is **NOT** an entirely vibe-coded project: I know the internals of OctoPrint and of its plugins in depth, and I carefully review every line of code and every rule before each commit. I am confident in the quality of the parts that matter most: the generated rules, the scanner and the scanner results.

## Features

- **Automatic rule generation** - Analyzes multiple OctoPrint versions to generate [Semgrep](https://semgrep.dev)/[Opengrep](https://www.opengrep.dev/) rules for deprecations and breaking changes
- **Hand-written rules** - Includes additional rules for security issues and code quality problems commonly found in plugins
- **Built-in downloader** - Fetches sources of multiple OctoPrint versions and plugins with a single command
- **Integrated scanner** - Scans one or more plugins at once with clear, actionable output

## Installation

```bash
git clone https://github.com/jacopotediosi/octoscanner.git
cd octoscanner
python -m venv venv
source ./venv/bin/activate # On Windows: venv\Scripts\activate
pip install .
```

## Usage

Below are the most common use cases. For a complete list of commands and options, see `octoscanner --help`.

### Download plugins

```bash
# Download the Telegram plugin to plugins_src/telegram
octoscanner download plugins telegram
```

### Scan a plugin

```bash
# Scan a plugin
octoscanner scan /path/to/my_plugin

# Scan multiple plugins
octoscanner scan /path/to/plugin1 /path/to/plugin2

# Filter by rule category or specific rule file
octoscanner scan /path/to/my_plugin -r deprecation -r breaking/python_symbols.yaml
```

#### Ignore false positives

Add [markers](https://semgrep.dev/docs/ignoring-files-folders-code#ignore-code-through-nosemgrep) (e.g. `# nosemgrep: BRK-PY-SYM-0001`, `// nosemgrep`) to your plugin code to skip specific lines or blocks.

You can also exclude specific rules during scanning with `--exclude-rule` (e.g. `octoscanner scan /path/to/my_plugin --exclude-rule BRK-PY-SYM-0001 --exclude-rule DEP-PY-SYM-0002`).

#### CI integration

Use `octoscanner scan` in your workflow. Its exit code tells whether the scanned plugins have issues, making CI integration straightforward:

| Exit code | Meaning |
|-----------|---------|
| `0` | The scan completed, and no scanned plugin has issues |
| `1` | At least one scanned plugin has issues |
| `2` | The scan failed, e.g. because of invalid arguments or internal errors |

Some options are useful in CI:

- `--format` chooses the output format: `ui` (panels, the default on interactive terminals), `text` (plain text that reads well in CI logs, the default otherwise), `markdown` (e.g. for a GitHub job summary or a pull request comment) or `json` (see [JSON output](#json-output)). Output is colored only on interactive terminals, and `--no-color` turns colors off there too.
- `--engine` chooses the scan engine between Semgrep and Opengrep, e.g. `--engine opengrep`. Without it, Octoscanner uses Opengrep if it's installed, and Semgrep otherwise. Opengrep is worth installing in CI: in my tests it cuts scan time in half compared to Semgrep.

Alternatively, you can [integrate Semgrep directly into your CI](https://semgrep.dev/docs/semgrep-ci/sample-ci-configs) using Octoscanner's generated rules.

#### JSON output

With `--format json`, the scan prints a single JSON object to stdout:

```json
{
  "octoscanner": {
    "version": "0.1.0",
    "release_date": null,
    "commit": null,
    "updated_at": null
  },
  "rules": {
    "rule_count": 957,
    "octoprint_versions": ["1.4.0", "1.5.0", "2.0.0", "2.1.0 (dev branch)"]
  },
  "engine": "Opengrep",
  "errors": [],
  "warnings": [
    {
      "engine": "Semgrep",
      "type": "PartialParsing",
      "path": "/path/to/my_plugin/extras/old_script.py",
      "message": "Syntax error at line /path/to/my_plugin/extras/old_script.py:24: `=` was unexpected"
    }
  ],
  "plugins": [
    {
      "plugin_path": "/path/to/my_plugin",
      "summary": {"breaking": 1, "security": 0, "deprecation": 0, "quality": 0},
      "breaking": [
        {
          "rule": {
            "id": "BRK-PY-SYM-0442",
            "type": "breaking",
            "message": "`octoprint.server.admin_permission` was deprecated since 1.4.0 and has been removed.",
            "severity": "CRITICAL",
            "suggestion": "Remove usage of `octoprint.server.admin_permission`. If there is no other way to support older OctoPrint versions, try to import its replacement first and import it only in the `except ImportError`.",
            "since": "2.0.0"
          },
          "file_path": "octoprint_my_plugin/__init__.py",
          "line_number": 18,
          "end_line_number": 18,
          "code_snippet": "      17 | import octoprint.plugin\n  >   18 | from octoprint.server import admin_permission\n      19 | "
        }
      ],
      "security": [],
      "deprecation": [],
      "quality": []
    }
  ],
  "rule_statistics": [
    {
      "rule_id": "BRK-PY-SYM-0442",
      "total_matches": 1,
      "plugins_matched": 1,
      "message": "`octoprint.server.admin_permission` was deprecated since 1.4.0 and has been removed."
    }
  ]
}
```

| Key | Content |
|-----|---------|
| `octoscanner` | Octoscanner that ran the scan: the `version` and `release_date` of a release, or the `commit` and the time of the last update (`updated_at`) of a Git checkout; the other two are `null` |
| `rules` | Rules used by the scan: their number in `rule_count`, and the `octoprint_versions` the generated rules come from |
| `engine` | Scan engine that ran the scan, `Opengrep` or `Semgrep` |
| `errors` | Errors that made the scan fail, each with the `engine` that reported it, its `type`, the `path` it is about and its `message`; the first three are `null` when unknown. Empty when the scan completed |
| `warnings` | Warnings of the scan, e.g. about files that Semgrep or Opengrep scanned only in part, with the same fields as `errors` |
| `plugins` | Each scanned plugin, with its `plugin_path`, a `summary` with the number of findings per category, and the findings in `breaking`, `security`, `deprecation` and `quality`. Each finding has the `rule` that reported it (`id`, `type`, `message`, `severity`, `suggestion`, `since`), the `file_path` relative to the plugin folder, the `line_number`, the `end_line_number` and a numbered `code_snippet` |
| `rule_statistics` | Rules that matched, most matched first, with their `rule_id`, `total_matches`, `plugins_matched` and `message` |

When the scan fails, only `octoscanner`, `errors` and `warnings` are filled in, and the exit code is `2`.

### Generate rules

Rules are typically generated by the Octoscanner maintainer for manual review and refinement. If you just want to scan plugins, use the included pre-generated rules.

Instead, if you're feeling adventurous...

```bash
# Step 1. Download OctoPrint sources for the most relevant versions
octoscanner download octoprint all

# Step 2. Dry run: analyze all downloaded versions, print what would be generated
octoscanner generate all

# Step 3. Generate and save rules to disk
octoscanner generate all --save
```

You can also analyze only the diff between two OctoPrint versions and generate rules for it:

```bash
octoscanner generate 1.10.0 1.11.0
```

## Demo

Generating rules for all OctoPrint versions from 1.4.0 to 2.0.0 takes less than 10 seconds:

[![Rule generation demo](https://asciinema.org/a/D92aTuEyok1VJIl5.png)](https://asciinema.org/a/D92aTuEyok1VJIl5)

Scanning the entire repository of 400+ OctoPrint plugins takes less than a minute:

[![Scan demo](https://asciinema.org/a/I7ZLwptHA3FHjyr5.png)](https://asciinema.org/a/I7ZLwptHA3FHjyr5)
