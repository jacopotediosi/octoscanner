from pathlib import Path

# Octoscanner version and release date
__version__ = "0.1.0"
__release_date__: str | None = None

# Octoscanner repository on GitHub
REPOSITORY = "jacopotediosi/octoscanner"
REPOSITORY_DEFAULT_BRANCH = "main"

# OctoPrint versions
OCTOPRINT_BUGFIX_BRANCH = "bugfix"
OCTOPRINT_BUGFIX_VERSION = "2.0.3"
OCTOPRINT_DEV_BRANCH = "dev"
OCTOPRINT_DEV_VERSION = "2.1.0"
OCTOPRINT_ALL_VERSION_TAGS = [
    "1.4.0",
    "1.5.0",
    "1.6.0",
    "1.7.0",
    "1.8.0",
    "1.9.0",
    "1.10.0",
    "1.11.0",
    "1.11.8",
    "2.0.0",
    "2.0.1",
    "2.0.2",
]
OCTOPRINT_ALL_VERSION_BRANCHES = {
    OCTOPRINT_BUGFIX_VERSION: OCTOPRINT_BUGFIX_BRANCH,
    OCTOPRINT_DEV_VERSION: OCTOPRINT_DEV_BRANCH,
}

# Plugins index
PLUGINS_INDEX_URL = "https://plugins.octoprint.org/plugins.json"

# Paths
OCTOPRINT_SRC_DIR = Path("octoprint_src")
PLUGINS_SRC_DIR = Path("plugins_src")
RULES_DIR = Path("rules")
