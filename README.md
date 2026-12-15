# Octoscanner

A static analysis tool for OctoPrint plugins. A static analysis tool for OctoPrint plugins. Detects usage of features deprecated or removed between OctoPrint versions, security issues, and common bad practices.

> [!WARNING]
> Please note that this tool is still a very early version and false positives are possible, as well as false negatives (the tool does not yet detect all deprecations/breaking changes, especially not frontend related things).

## Features

- **Automatic rule generation** - Analyzes multiple OctoPrint versions to generate [Semgrep](https://semgrep.dev) rules for deprecations and breaking changes
- **Hand-written rules** - Includes additional rules for security issues and code quality problems commonly found in plugins
- **Built-in downloader** - Fetches sources of multiple OctoPrint versions and plugins with a single command
- **Integrated scanner** - Scans one or more plugins at once with clear, actionable output

## The Generator

The core of Octoscanner is the `generator` module, which analyzes OctoPrint sources and automatically produces Semgrep rules.

The generator runs a two-phase pipeline:

1. **Analyzers** (`generator/analyzers/`) - Parse OctoPrint source code to extract useful information (e.g., class hierarchies and deprecation markers).

2. **Processors** (`generator/processors/`) - Consume analyzer results to build Semgrep rules (e.g., deprecation and breaking change rules).

## Installation

```bash
git clone https://github.com/jacopotediosi/octoscanner.git
cd octoscanner
python -m venv venv
source ./venv/bin/activate # On Windows: venv\Scripts\activate
pip install .
```

## Usage

Below are the most common usages. For a complete list of commands and options, see `octoscanner --help`.


### Download plugins
```bash
# Download Telegram plugin to plugins_src/telegram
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

Add [markers](https://semgrep.dev/docs/ignoring-files-folders-code#ignore-code-through-nosemgrep) (e.g., `# nosemgrep: BRK-PY-SYM-0001`, `// nosemgrep`) in your plugin code to skip specific lines or blocks.

You can also exclude specific rules during scanning with `--exclude-rule` (e.g., `octoscanner scan /path/to/my_plugin --exclude-rule BRK-PY-SYM-0001 --exclude-rule DEP-PY-SYM-0002`).

#### CI Integration

Use `octoscanner scan` in your workflow, optionally with `--no-color` or `--format json`. Its exit code tells whether the scanned plugins have issues, making CI integration straightforward:

| Exit code | Meaning |
|-----------|---------|
| `0` | The scan completed, and no scanned plugin has issues |
| `1` | At least one scanned plugin has issues |
| `2` | The scan failed, e.g. because of invalid arguments or internal errors |

Alternatively, [integrate Semgrep directly into your CI](https://semgrep.dev/docs/semgrep-ci/sample-ci-configs) using Octoscanner's generated rules.

Consider [Opengrep](https://www.opengrep.dev/) as an alternative - in my tests it cuts scan time in half compared to Semgrep, saving CI minutes.

#### JSON output

With `--format json`, the scan prints a single JSON object to stdout:

```json
{
  "octoscanner_version": "0.1.0",
  "errors": [],
  "warnings": [
    {
      "engine": "Semgrep",
      "type": "PartialParsing",
      "path": "/path/to/my_plugin/extras/old_script.py",
      "message": "Syntax error at line /path/to/my_plugin/extras/old_script.py:24: `=` was unexpected"
    }
  ],
  "rule_files": [
    {
      "path": "breaking/python_symbols.yaml",
      "octoscanner_version": "0.1.0",
      "generated_at": "2026-12-12T17:07:18+00:00",
      "octoprint_versions": ["1.4.0", "1.5.0", "2.0.0"]
    },
    {
      "path": "security/python_api.yaml",
      "octoscanner_version": null,
      "generated_at": null,
      "octoprint_versions": null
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
            "suggestion": "Remove usage of `octoprint.server.admin_permission`.",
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
| `octoscanner_version` | Octoscanner version that ran the scan |
| `errors` | Errors that made the scan fail, each with the `engine` that reported it, its `type`, the `path` it is about and its `message`; the first three are `null` when unknown. Empty when the scan completed |
| `warnings` | Warnings of the scan, e.g. about files that Semgrep or Opengrep scanned only in part, with the same fields as `errors` |
| `rule_files` | Rule files used by the scan, with their `path` and, for generated files, the `octoscanner_version`, `generated_at` and `octoprint_versions` that produced them (`null` for hand-written files) |
| `plugins` | Each scanned plugin, with its `plugin_path`, a `summary` with the number of findings per category, and the findings in `breaking`, `security`, `deprecation` and `quality`. Each finding has the `rule` that reported it (`id`, `type`, `message`, `severity`, `suggestion`, `since`), the `file_path` relative to the plugin folder, the `line_number`, the `end_line_number` and a numbered `code_snippet` |
| `rule_statistics` | Rules that matched, most matched first, with their `rule_id`, `total_matches`, `plugins_matched` and `message` |

When the scan fails, `rule_files`, `plugins` and `rule_statistics` are empty, and the exit code is `2`.

### Generate rules

Rules are typically generated by the Octoscanner maintainer for manual review and refinement. If you just want to scan plugins, use the included pre-generated rules.

Instead, if you're feeling adventurous...

```bash
# Step 1. Download OctoPrint sources for the most relevant versions
octoscanner download octoprint all

# Step 2. Dry-run: analyze all downloaded versions, print what would be generated
octoscanner generate all

# Step 3. Generate and save rules to disk
octoscanner generate all --save
```

You can also analyze only the diff between two OctoPrint versions and generate rules for those:

```bash
octoscanner generate 1.10.0 1.11.0
```

## Demo

Generating rules for all OctoPrint versions from 1.4.0 to 2.0.0 takes less than 10 seconds:

[![Rule generation demo](https://asciinema.org/a/D92aTuEyok1VJIl5.svg)](https://asciinema.org/a/D92aTuEyok1VJIl5)

Scanning the entire repository of 400+ OctoPrint plugins takes less than a minute:

[![Scan demo](https://asciinema.org/a/I7ZLwptHA3FHjyr5.svg)](https://asciinema.org/a/I7ZLwptHA3FHjyr5)
