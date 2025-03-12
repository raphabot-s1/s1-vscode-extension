import * as vscode from 'vscode';
import * as path from 'path';
import * as fs from 'fs';
import { exec } from 'child_process';

let activeWebviewPanel: vscode.WebviewPanel | undefined = undefined;
let diagnosticsCollection: vscode.DiagnosticCollection | undefined = undefined;

export function activate(context: vscode.ExtensionContext) {
    const secretsProvider = new SecretsProvider();
    vscode.window.registerTreeDataProvider('secretsView', secretsProvider);

    // Initialize the diagnostics collection
    diagnosticsCollection = vscode.languages.createDiagnosticCollection('secrets');

    // Load existing results on activation
    loadExistingResults(secretsProvider);

    // Command to manually trigger the scan
    let disposable = vscode.commands.registerCommand('new-s1-extension.scan', (fileUri: vscode.Uri | undefined) => {
        if (!fileUri && vscode.window.activeTextEditor) {
            fileUri = vscode.window.activeTextEditor.document.uri;
        }

        if (!fileUri) {
            vscode.window.showErrorMessage('No file or folder selected for scanning.');
            return;
        }

        const workspaceFolders = vscode.workspace.workspaceFolders;
        if (!workspaceFolders || workspaceFolders.length === 0) {
            vscode.window.showErrorMessage('No workspace folder is open.');
            return;
        }
        const workspaceRoot = workspaceFolders[0].uri.fsPath;

        const outputFile = path.join(workspaceRoot, '.s1', 'secrets-results.json');

        if (!fs.existsSync(path.dirname(outputFile))) {
            fs.mkdirSync(path.dirname(outputFile), { recursive: true });
        }

        exec(`s1-cns-cli --output-format JSON --output-file ${outputFile} scan secret --skip-path ".s1/" -d ${workspaceRoot}`, (error, stdout, stderr) => {
            // if (error) {
            //     vscode.window.showErrorMessage(`Error: ${stderr}`);
            //     return;
            // }

            fs.readFile(outputFile, 'utf8', (err, data) => {
                if (err) {
                    vscode.window.showErrorMessage(`Error reading results: ${err.message}`);
                    return;
                }

                const results = JSON.parse(data);
                secretsProvider.refresh(results, workspaceRoot);
                updateDiagnostics(results, workspaceRoot);
            });
        });
    });

    context.subscriptions.push(disposable);

    // Automatically trigger the scan when a Python file is saved
    vscode.workspace.onDidSaveTextDocument((document) => {
        if (document.languageId === 'python') {
            vscode.commands.executeCommand('new-s1-extension.scan', document.uri);
        }
    });

    // Handle TreeView item clicks
    vscode.commands.registerCommand('new-s1-extension.openFinding', (filePath: string, line: number, finding: any) => {
        openFileAtLine(filePath, line);
        openFindingDetails(finding);
    });
}

// Load existing results on activation
function loadExistingResults(secretsProvider: SecretsProvider) {
    const workspaceFolders = vscode.workspace.workspaceFolders;
    if (!workspaceFolders || workspaceFolders.length === 0) {
        return;
    }

    const workspaceRoot = workspaceFolders[0].uri.fsPath;
    const outputFile = path.join(workspaceRoot, '.s1', 'secrets-results.json');

    if (fs.existsSync(outputFile)) {
        fs.readFile(outputFile, 'utf8', (err, data) => {
            if (err) {
                vscode.window.showErrorMessage(`Error reading results: ${err.message}`);
                return;
            }

            const results = JSON.parse(data);
            secretsProvider.refresh(results, workspaceRoot);
            updateDiagnostics(results, workspaceRoot);
        });
    }
}

// Update diagnostics for findings
function updateDiagnostics(results: any[], workspaceRoot: string) {
    if (!diagnosticsCollection) {
        diagnosticsCollection = vscode.languages.createDiagnosticCollection('secrets');
    }

    // Clear existing diagnostics
    diagnosticsCollection.clear();

    const diagnosticMap = new Map<string, vscode.Diagnostic[]>();

    results.forEach((result: any) => {
        const filePath = path.join(workspaceRoot, result.filePath);
        const severity = getDiagnosticSeverity(result.severity);
        const diagnostic = new vscode.Diagnostic(
            new vscode.Range(result.detectedSecret.primaryComponentLine - 1, 0, result.detectedSecret.primaryComponentLine - 1, 100),
            `Secret detected: ${result.title}`,
            severity
        );

        if (!diagnosticMap.has(filePath)) {
            diagnosticMap.set(filePath, []);
        }
        diagnosticMap.get(filePath)!.push(diagnostic);
    });

    diagnosticMap.forEach((diags, file) => {
        diagnosticsCollection!.set(vscode.Uri.file(file), diags);
    });
}

// Map severity to DiagnosticSeverity
function getDiagnosticSeverity(severity: string): vscode.DiagnosticSeverity {
    switch (severity) {
        case 'CRITICAL':
        case 'HIGH':
            return vscode.DiagnosticSeverity.Error;
        case 'MEDIUM':
            return vscode.DiagnosticSeverity.Warning;
        case 'LOW':
            return vscode.DiagnosticSeverity.Information;
        default:
            return vscode.DiagnosticSeverity.Warning;
    }
}

// Open file and navigate to line in the current editor group
function openFileAtLine(filePath: string, line: number) {
    const uri = vscode.Uri.file(filePath);

    // Check if the file is already open
    const existingEditor = vscode.window.visibleTextEditors.find(editor => editor.document.uri.fsPath === uri.fsPath);

    if (existingEditor) {
        // If the file is already open, switch to it
        vscode.window.showTextDocument(existingEditor.document, { viewColumn: existingEditor.viewColumn });
    } else {
        // If the file is not open, open it in the current editor group
        vscode.workspace.openTextDocument(uri).then((document) => {
            vscode.window.showTextDocument(document, { viewColumn: vscode.ViewColumn.Active });
        });
    }

    // Move the cursor to the line
    const editor = vscode.window.activeTextEditor;
    if (editor) {
        const position = new vscode.Position(line - 1, 0);
        editor.selection = new vscode.Selection(position, position);
        editor.revealRange(new vscode.Range(position, position), vscode.TextEditorRevealType.InCenter);
    }
}

// Open finding details in a new editor group or update an existing one
function openFindingDetails(finding: any) {
    if (activeWebviewPanel) {
        // If the Webview panel is already open, update its content
        updateWebviewPanel(activeWebviewPanel, finding);
        activeWebviewPanel.reveal(vscode.ViewColumn.Beside); // Bring the panel into focus
    } else {
        // If the Webview panel is not open, create a new one
        activeWebviewPanel = vscode.window.createWebviewPanel(
            'findingDetails',
            `Finding: ${finding.title}`,
            vscode.ViewColumn.Beside, // Open in a new editor group beside the current one
            {}
        );

        // Update the Webview panel content
        updateWebviewPanel(activeWebviewPanel, finding);

        // Handle panel disposal
        activeWebviewPanel.onDidDispose(() => {
            activeWebviewPanel = undefined;
        });
    }
}

// Update the content of the Webview panel
function updateWebviewPanel(panel: vscode.WebviewPanel, finding: any) {
    const verifiedStatus = finding.isSecretVerified ? 'Verified' : 'Not Verified';
    const severityColor = getSeverityColor(finding.severity);

    panel.webview.html = `
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>Finding Details</title>
            <style>
                body {
                    font-family: Arial, sans-serif;
                    padding: 20px;
                    background-color: #1e1e1e;
                    color: #ffffff;
                }
                h1 {
                    margin-bottom: 20px;
                }
                .detail {
                    margin-bottom: 15px;
                }
                .detail strong {
                    color: #569cd6;
                }
                .verified {
                    color: ${finding.isSecretVerified ? '#f44336' : '#4caf50' };
                }
            </style>
        </head>
        <body>
            <h1>Secret: ${finding.title}</h1>
            <div class="detail"><strong>File Path:</strong> ${finding.filePath}</div>
            <div class="detail"><strong>Verified:</strong> <span class="verified">${verifiedStatus}</span></div>
            <div class="detail"><strong>Severity:</strong> <span style="color: ${severityColor};">${finding.severity}</span></div>
            <div class="detail"><strong>Description:</strong> ${finding.description}</div>
            <div class="detail"><strong>Impact:</strong> ${finding.impact}</div>
            <div class="detail"><strong>Recommended Action:</strong> ${finding.recommendedAction}</div>
        </body>
        </html>
    `;
}

// Get color for severity
function getSeverityColor(severity: string): string {
    switch (severity) {
        case 'CRITICAL':
            return '#ff4444';
        case 'HIGH':
            return '#ff6666';
        case 'MEDIUM':
            return '#ffcc00';
        case 'LOW':
            return '#66cc66';
        default:
            return '#ffffff';
    }
}

// Severity levels and their corresponding icons
const SEVERITY_ICONS = {
    CRITICAL: '‼️',
    HIGH: '❗️',
    MEDIUM: '⚠️',
    LOW: 'ℹ️'
};

// Severity levels and their corresponding order
const SEVERITY_ORDER = {
    CRITICAL: 0,
    HIGH: 1,
    MEDIUM: 2,
    LOW: 3
};

class SecretsProvider implements vscode.TreeDataProvider<FileItem | FindingItem> {
    private _onDidChangeTreeData: vscode.EventEmitter<FileItem | FindingItem | undefined> = new vscode.EventEmitter<FileItem | FindingItem | undefined>();
    readonly onDidChangeTreeData: vscode.Event<FileItem | FindingItem | undefined> = this._onDidChangeTreeData.event;

    private files: Map<string, FindingItem[]> = new Map();

    refresh(results: any[], workspaceRoot: string) {
        this.files.clear();

        results.forEach((result) => {
            const filePath = path.join(workspaceRoot, result.filePath);
            const relativePath = path.relative(workspaceRoot, filePath);

            if (!this.files.has(relativePath)) {
                this.files.set(relativePath, []);
            }
            this.files.get(relativePath)!.push(new FindingItem(
                result.title,
                result.severity,
                result.detectedSecret.primaryComponentLine,
                filePath,
                result
            ));
        });

        this._onDidChangeTreeData.fire(undefined);
    }

    getTreeItem(element: FileItem | FindingItem): vscode.TreeItem {
        return element;
    }

    getChildren(element?: FileItem | FindingItem): Thenable<(FileItem | FindingItem)[]> {
        if (element) {
            // Return findings for a file, ordered by severity
            if (element instanceof FileItem) {
                const findings = this.files.get(element.relativePath) || [];
                findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
                return Promise.resolve(findings);
            }
            return Promise.resolve([]);
        } else {
            // Return all files, ordered by the highest severity of their findings
            const fileItems = Array.from(this.files.entries()).map(([relativePath, findings]) => {
                const highestSeverity = findings.reduce((max, finding) => {
                    return SEVERITY_ORDER[finding.severity] < SEVERITY_ORDER[max] ? finding.severity : max;
                }, findings[0].severity);
                return new FileItem(relativePath, highestSeverity);
            });

            fileItems.sort((a, b) => SEVERITY_ORDER[a.highestSeverity] - SEVERITY_ORDER[b.highestSeverity]);
            return Promise.resolve(fileItems);
        }
    }
}

class FileItem extends vscode.TreeItem {
    constructor(
        public readonly relativePath: string,
        public readonly highestSeverity: string
    ) {
        super(`${SEVERITY_ICONS[highestSeverity]} ${relativePath}`, vscode.TreeItemCollapsibleState.Collapsed);
        this.tooltip = relativePath;
        this.iconPath = vscode.ThemeIcon.File;
    }
}

class FindingItem extends vscode.TreeItem {
    constructor(
        public readonly label: string,
        public readonly severity: string,
        public readonly line: number,
        public readonly filePath: string,
        public readonly finding: any
    ) {
        super(`${SEVERITY_ICONS[severity]} ${label}`, vscode.TreeItemCollapsibleState.None);
        this.tooltip = `${this.label} - ${this.severity}`;
        this.description = `Line ${line}`;
        this.command = {
            command: 'new-s1-extension.openFinding',
            title: 'Open Finding',
            arguments: [filePath, line, finding]
        };
    }
}