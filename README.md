# sentinelone-extension README

This is the README for the extension "sentinelone-extension".

## Features

Scans project files for:
- Secrets: Detect exposed credentials and sensitive information in your code
- IaC misconfigurations: Find security issues in your infrastructure-as-code files
- Vulnerabilities: Identify vulnerable dependencies in your project files

## Requirements

Have the s1-cns-cli installed and configured.

## Extension Settings

None as of right now.

## Known Issues

For files that are not open, it might open a second tab group.

## Release Notes

### 0.2.0

* Added vulnerability scanning support to detect dependencies with known vulnerabilities
* Moved scan results storage to VS Code's extension storage (no longer pollutes workspace with .s1 directory)
* Fixed issue with scan command when no file is selected (automatically uses workspace root)
* UI improvements for vulnerability findings display
* Moved scan results storage to VS Code's extension storage (no longer pollutes workspace with .s1 directory)

### 0.1.2

* Adding all CLI supported languages.

### 0.1.1

* Quality of life improvements: message to note that there are no results available yet and a message to let the user know there's an ongoing scan going on.

### 0.1.0

* First release

