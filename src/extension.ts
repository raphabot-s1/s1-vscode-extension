import * as vscode from 'vscode';
import * as path from 'path';
import * as fs from 'fs';
import * as fsPromises from 'fs/promises';
import { exec } from 'child_process';

// Helper functions for storage path management
function getStoragePath(workspaceFolder: string, scanType: 'secret' | 'iac' | 'vuln'): string {
    // Create a hash of the workspace path to ensure unique storage per workspace
    const workspaceHash = Buffer.from(workspaceFolder).toString('base64').replace(/[/+=]/g, '_');
    
    // Use the extension's storage path
    const storagePath = path.join(
        extensionContext.storageUri!.fsPath,
        'scan-results',
        workspaceHash
    );
    
    // Create the directory if it doesn't exist
    if (!fs.existsSync(storagePath)) {
        fs.mkdirSync(storagePath, { recursive: true });
    }
    
    return path.join(storagePath, `${scanType}-results.json`);
}



let activeWebviewPanel: vscode.WebviewPanel | undefined = undefined;
let secretsDiagnosticsCollection: vscode.DiagnosticCollection | undefined = undefined;
let iacDiagnosticsCollection: vscode.DiagnosticCollection | undefined = undefined;
let vulnDiagnosticsCollection: vscode.DiagnosticCollection | undefined = undefined;

const SUPPORTED_SECRET_LANGUAGES = ['python', 'javascript', 'php', 'xml', 'typescript', 'java', 'ruby', 'go', 'csharp', 'plaintext'];
const SUPPORTED_IAC_LANGUAGES = ['terraform', 'yaml', 'json', 'bicep'];
const SUPPORTED_VULN_LANGUAGES = ['python', 'javascript', 'typescript', 'java', 'ruby', 'go', 'php'];

// Global variable to store the extension context for accessing storage paths
let extensionContext: vscode.ExtensionContext;

export function activate(context: vscode.ExtensionContext) {
    // Store the extension context for later use
    extensionContext = context;
    const secretsProvider = new SecretsProvider();
    const iacProvider = new IacProvider();
    const vulnProvider = new VulnProvider();
    vscode.window.registerTreeDataProvider('secretsView', secretsProvider);
    vscode.window.registerTreeDataProvider('iacView', iacProvider);
    vscode.window.registerTreeDataProvider('vulnView', vulnProvider);
    secretsDiagnosticsCollection = vscode.languages.createDiagnosticCollection('secrets');
    iacDiagnosticsCollection = vscode.languages.createDiagnosticCollection('iac');
    vulnDiagnosticsCollection = vscode.languages.createDiagnosticCollection('vuln');
    
    // Load existing results on activation
    if (vscode.workspace.workspaceFolders && vscode.workspace.workspaceFolders.length > 0) {
        loadExistingResults(secretsProvider, iacProvider, vulnProvider);
    }

    // Command to manually trigger the secrets scan
    let secretsScanDisposable = vscode.commands.registerCommand('sentinelone-extension.scanSecrets', (fileUri: vscode.Uri | undefined) => {
        scan(fileUri, 'secret', secretsProvider, secretsDiagnosticsCollection);
    });

    // Command to manually trigger the IaC scan
    let iacScanDisposable = vscode.commands.registerCommand('sentinelone-extension.scanIac', (fileUri: vscode.Uri | undefined) => {
        scan(fileUri, 'iac', iacProvider, iacDiagnosticsCollection);
    });
    
    // Command to manually trigger the Vulnerability scan
    let vulnScanDisposable = vscode.commands.registerCommand('sentinelone-extension.scanVuln', (fileUri: vscode.Uri | undefined) => {
        scan(fileUri, 'vuln', vulnProvider, vulnDiagnosticsCollection);
    });

    context.subscriptions.push(secretsScanDisposable, iacScanDisposable, vulnScanDisposable);

    // Automatically trigger the secrets scan when a Python or JavaScript file is saved
    vscode.workspace.onDidSaveTextDocument((document) => {
        if (SUPPORTED_SECRET_LANGUAGES.includes(document.languageId)) {
            vscode.commands.executeCommand('sentinelone-extension.scanSecrets', document.uri);
        }
    });

    // Automatically trigger the IaC scan when a Terraform file is saved
    vscode.workspace.onDidSaveTextDocument((document) => {
        if (SUPPORTED_IAC_LANGUAGES.includes(document.languageId)) {
            vscode.commands.executeCommand('sentinelone-extension.scanIac', document.uri);
        }
    });
    
    // Automatically trigger the Vulnerability scan when a supported file is saved
    vscode.workspace.onDidSaveTextDocument((document) => {
        if (SUPPORTED_VULN_LANGUAGES.includes(document.languageId)) {
            vscode.commands.executeCommand('sentinelone-extension.scanVuln', document.uri);
        }
    });

    // Handle TreeView item clicks for secrets
    vscode.commands.registerCommand('sentinelone-extension.openFinding', async (filePath: string, line: number, finding: any) => {
        try {
            // Ensure the file is opened and the cursor is moved before opening the Webview panel
            await openFileAtLine(filePath, line);
            openFindingDetails(finding);
        } catch (error: any) {
            vscode.window.showErrorMessage(`Failed to open file: ${error.message}`);
        }
    });

    // Handle TreeView item clicks for IaC
    vscode.commands.registerCommand('sentinelone-extension.openIacFinding', async (filePath: string, line: number, finding: any) => {
        try {
            // Ensure the file is opened and the cursor is moved before opening the Webview panel
            await openFileAtLine(filePath, line);
            openFindingDetails(finding);
        } catch (error: any) {
            vscode.window.showErrorMessage(`Failed to open file: ${error.message}`);
        }
    });
}

// Load existing results on activation
function loadExistingResults(secretsProvider: SecretsProvider, iacProvider: IacProvider, vulnProvider: VulnProvider) {
    // Get workspace root path
    const workspaceFolders = vscode.workspace.workspaceFolders;
    if (!workspaceFolders) {
        return;
    }
    const workspaceRoot = workspaceFolders[0].uri.fsPath;
    
    // Load secrets results from the new storage location
    const secretsOutputFile = getStoragePath(workspaceRoot, 'secret');
    if (fs.existsSync(secretsOutputFile)) {
        fs.readFile(secretsOutputFile, 'utf8', (err, data) => {
            if (err) {
                vscode.window.showErrorMessage(`Error reading secrets results: ${err.message}`);
                return;
            }

            try {
                const results = JSON.parse(data);
                secretsProvider.refresh(results, workspaceRoot);
                updateDiagnostics(results, workspaceRoot, secretsDiagnosticsCollection!);
            } catch (parseErr) {
                console.error('Error parsing secrets results:', parseErr);
                secretsProvider.setPlaceholderMessage('Error loading scan results.');
            }
        });
    } else {
        // Show a message in the TreeView if no secrets results are found
        secretsProvider.setPlaceholderMessage('Run a secrets scan to see results.');
    }

    // Load IaC results from the new storage location
    const iacOutputFile = getStoragePath(workspaceRoot, 'iac');
    if (fs.existsSync(iacOutputFile)) {
        fs.readFile(iacOutputFile, 'utf8', (err, data) => {
            if (err) {
                vscode.window.showErrorMessage(`Error reading IaC results: ${err.message}`);
                return;
            }

            try {
                const results = JSON.parse(data);
                iacProvider.refresh(results, workspaceRoot);
                updateDiagnostics(results, workspaceRoot, iacDiagnosticsCollection!);
            } catch (parseErr) {
                console.error('Error parsing IaC results:', parseErr);
                iacProvider.setPlaceholderMessage('Error loading scan results.');
            }
        });
    } else {
        // Show a message in the TreeView if no IaC results are found
        iacProvider.setPlaceholderMessage('Run an IaC scan to see results.');
    }
    
    // Load Vulnerability results from the new storage location
    const vulnOutputFile = getStoragePath(workspaceRoot, 'vuln');
    if (fs.existsSync(vulnOutputFile)) {
        fs.readFile(vulnOutputFile, 'utf8', (err, data) => {
            if (err) {
                vscode.window.showErrorMessage(`Error reading vulnerability results: ${err.message}`);
                return;
            }

            try {
                const results = JSON.parse(data);
                vulnProvider.refresh(results, workspaceRoot);
                updateDiagnostics(results, workspaceRoot, vulnDiagnosticsCollection!);
            } catch (parseErr) {
                console.error('Error parsing vulnerability results:', parseErr);
                vulnProvider.setPlaceholderMessage('Error loading scan results.');
            }
        });
    } else {
        // Show a message in the TreeView if no vulnerability results are found
        vulnProvider.setPlaceholderMessage('Run a vulnerability scan to see results.');
    }
}

// Scan for secrets, IaC, or vulnerabilities
function scan(fileUri: vscode.Uri | undefined, scanType: 'secret' | 'iac' | 'vuln', provider: SecretsProvider | IacProvider | VulnProvider, diagnosticsCollection: vscode.DiagnosticCollection | undefined) {
    // Try to use active editor file if no specific file is provided
    if (!fileUri && vscode.window.activeTextEditor) {
        fileUri = vscode.window.activeTextEditor.document.uri;
    }

    // Get workspace information
    const workspaceFolders = vscode.workspace.workspaceFolders;
    if (!workspaceFolders || workspaceFolders.length === 0) {
        vscode.window.showErrorMessage('No workspace folder is open.');
        return;
    }
    
    // If no file is specified, use the workspace root instead
    if (!fileUri) {
        fileUri = workspaceFolders[0].uri;
    }
    const workspaceRoot = workspaceFolders[0].uri.fsPath;

    // Use the new storage path for results
    const outputFile = getStoragePath(workspaceRoot, scanType);

    if (!fs.existsSync(path.dirname(outputFile))) {
        fs.mkdirSync(path.dirname(outputFile), { recursive: true });
    }

    // Set scan in progress
    provider.setScanInProgress(true);

    exec(`s1-cns-cli --output-format JSON --output-file "${outputFile}" scan ${scanType} -d ${workspaceRoot}`, (error, stdout, stderr) => {
        // Clear scan in progress
        provider.setScanInProgress(false);

        // Check if file exists, if not create an empty JSON array file
        if (!fs.existsSync(outputFile)) {
            try {
                fs.writeFileSync(outputFile, '[]', 'utf8');
                console.log(`Created empty results file at ${outputFile} as no detections were found`);
            } catch (writeError) {
                vscode.window.showErrorMessage(`Error creating empty results file: ${writeError}`);
                return;
            }
        }

        // Read results file
        fs.readFile(outputFile, 'utf8', (err, data) => {
            if (err) {
                vscode.window.showErrorMessage(`Error reading results: ${err.message}`);
                return;
            }

            try {
                const results = JSON.parse(data);
                
                // Update UI and diagnostics
                provider.refresh(results, workspaceRoot);
                updateDiagnostics(results, workspaceRoot, diagnosticsCollection);
                
                // Show appropriate message when no detections are found
                if (results.length === 0) {
                    provider.setPlaceholderMessage(`No ${scanType} detections found in this workspace.`);
                }
            } catch (parseError) {
                vscode.window.showErrorMessage(`Error parsing scan results: ${parseError}`);
                // Create valid empty JSON array if parsing failed
                fs.writeFileSync(outputFile, '[]', 'utf8');
                provider.refresh([], workspaceRoot);
                provider.setPlaceholderMessage(`No valid ${scanType} results found.`);
            }
        });
    });
}

// Update diagnostics for findings
function updateDiagnostics(results: any[], workspaceRoot: string, diagnosticsCollection: vscode.DiagnosticCollection | undefined) {
    if (!diagnosticsCollection) {
        vscode.window.showErrorMessage('There was an error updating the Diagnostics.');
        return;
    }
    diagnosticsCollection.clear();

    const diagnosticMap = new Map<string, vscode.Diagnostic[]>();

    results.forEach((result: any) => {
        let resultFilePath, leadingMessage = "";
        let startLine, endLine = 0;
        if (diagnosticsCollection.name === "secrets"){
            resultFilePath = result.filePath;
            startLine = result.detectedSecret.primaryComponentLine;
            endLine = startLine + 1;
            leadingMessage = "[S1] Secret";
        }
        // Vulnerabilities
        else if (diagnosticsCollection.name === "vuln") {
            resultFilePath = result.paths[0];
            startLine = result.line_number || 1;
            endLine = startLine + 1;
            leadingMessage = "[S1] Vulnerability";
        }
        // IaC
        else {
            resultFilePath = result.file_path;
            startLine = result.code_start_line;
            endLine = result.code_end_line;
            leadingMessage = "[S1] IaC Misconfiguration";
        }
        const filePath = path.join(workspaceRoot, resultFilePath);
        const severity = getDiagnosticSeverity(result.severity);
        const diagnostic = new vscode.Diagnostic(
            new vscode.Range(startLine - 1, 0, endLine - 1, 100),
            `${leadingMessage}: ${result.title}`,
            severity
        );

        if (!diagnosticMap.has(filePath)) {
            diagnosticMap.set(filePath, []);
        }
        diagnosticMap.get(filePath)!.push(diagnostic);
    });

    diagnosticMap.forEach((diags, file) => {
        diagnosticsCollection.set(vscode.Uri.file(file), diags);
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

// Open file and navigate to line in the correct tab group
function openFileAtLine(filePath: string, line: number): Promise<void> {
    return new Promise((resolve, reject) => {
        const uri = vscode.Uri.file(filePath);

        // Iterate over all tab groups to find the file
        for (const tabGroup of vscode.window.tabGroups.all) {
            for (const tab of tabGroup.tabs) {
                if (tab.input instanceof vscode.TabInputText) {
                    if (tab.input.uri.fsPath === uri.fsPath) {
                        // If the file is already open in this tab group, switch to it
                        vscode.window.showTextDocument(tab.input.uri, {
                            viewColumn: tabGroup.viewColumn, // Open in the correct tab group
                            preserveFocus: true // Keep focus on the current editor
                        }).then((editor) => {
                            // Move the cursor to the line
                            const position = new vscode.Position(line - 1, 0);
                            editor.selection = new vscode.Selection(position, position);
                            editor.revealRange(new vscode.Range(position, position), vscode.TextEditorRevealType.InCenter);
                            resolve(); // Resolve the promise after the file is opened and the cursor is moved
                        }, (error: Error) => {
                            reject(error); // Reject the promise if there's an error
                        });
                        return; // Exit the function after switching to the file
                    }
                }
            }
        }

        // If the file is not open in any tab group, open it in the current tab group
        vscode.workspace.openTextDocument(uri).then((document) => {
            vscode.window.showTextDocument(document, {
                viewColumn: vscode.ViewColumn.Active, // Open in the current tab group
                preserveFocus: true // Keep focus on the current editor
            }).then((editor) => {
                // Move the cursor to the line
                const position = new vscode.Position(line - 1, 0);
                editor.selection = new vscode.Selection(position, position);
                editor.revealRange(new vscode.Range(position, position), vscode.TextEditorRevealType.InCenter);
                resolve(); // Resolve the promise after the file is opened and the cursor is moved
            }, (error: Error) => {
                reject(error); // Reject the promise if there's an error
            });
        }, (error) => {
            reject(error); // Reject the promise if there's an error
        });
    });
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
    const severityColor = getSeverityColor(finding.severity);

    // Determine if this is an IaC finding
    const isIacFinding = finding.hasOwnProperty('file_path');

    // Set Title
    const findingTitle = isIacFinding ? `Misconfiguration: ${finding.title}`: `Secret: ${finding.title}`;

    // Construct the HTML content
    let htmlContent = `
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
            <h1>${findingTitle}</h1>
            <div class="detail"><strong>File Path:</strong> ${isIacFinding ? finding.file_path : finding.filePath}</div>
    `;
    
    // Add verified status for secrets findings
    if (!isIacFinding) {
        const verifiedStatus = finding.isSecretVerified ? 'Verified' : 'Not Verified';
        htmlContent += `
            <div class="detail"><strong>Verified:</strong> <span class="verified">${verifiedStatus}</span></div>
        `;
    }
    htmlContent += `
            <div class="detail"><strong>Severity:</strong> <span style="color: ${severityColor};">${finding.severity}</span></div>
            <div class="detail"><strong>Description:</strong> ${finding.description}</div>
            <div class="detail"><strong>Impact:</strong> ${finding.impact}</div>
            
    `;

    // Add recommended action
    const recommendedAction = isIacFinding ? finding.recommended_action : finding.recommendedAction;
    htmlContent += `
            <div class="detail"><strong>Recommended Action:</strong> ${recommendedAction}</div>
        </body>
        </html>
    `;

    panel.webview.html = htmlContent;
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

class SecretsProvider implements vscode.TreeDataProvider<FileItem | FindingItem | PlaceholderItem> {
    private _onDidChangeTreeData: vscode.EventEmitter<FileItem | FindingItem | PlaceholderItem | undefined> = new vscode.EventEmitter<FileItem | FindingItem | PlaceholderItem | undefined>();
    readonly onDidChangeTreeData: vscode.Event<FileItem | FindingItem | PlaceholderItem | undefined> = this._onDidChangeTreeData.event;

    private files: Map<string, FindingItem[]> = new Map();
    private placeholderMessage: string | undefined = undefined;
    private scanInProgress: boolean = false; // Track whether a scan is in progress

    refresh(results: any[], workspaceRoot: string) {
        this.files.clear();
        this.placeholderMessage = undefined; // Clear the placeholder message when results are loaded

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

    setPlaceholderMessage(message: string) {
        this.placeholderMessage = message;
        this._onDidChangeTreeData.fire(undefined); // Refresh the TreeView
    }

    setScanInProgress(inProgress: boolean) {
        this.scanInProgress = inProgress;
        this._onDidChangeTreeData.fire(undefined); // Refresh the TreeView
    }

    getTreeItem(element: FileItem | FindingItem | PlaceholderItem): vscode.TreeItem {
        return element;
    }

    getChildren(element?: FileItem | FindingItem | PlaceholderItem): Thenable<(FileItem | FindingItem | PlaceholderItem)[]> {
        if (element) {
            // Return findings for a file, ordered by severity
            if (element instanceof FileItem) {
                const findings = this.files.get(element.relativePath) || [];
                findings.sort((a, b) => SEVERITY_ORDER[a.severity as keyof typeof SEVERITY_ORDER] - SEVERITY_ORDER[b.severity as keyof typeof SEVERITY_ORDER]);
                return Promise.resolve(findings);
            }
            return Promise.resolve([]);
        } else {
            // Show the scan in progress message if a scan is running
            if (this.scanInProgress) {
                return Promise.resolve([new PlaceholderItem('Scan in progress...')]);
            }

            // Return all files, ordered by the highest severity of their findings
            if (this.files.size > 0) {
                const fileItems = Array.from(this.files.entries()).map(([relativePath, findings]) => {
                    const highestSeverity = findings.reduce((max, finding) => {
                        return SEVERITY_ORDER[finding.severity as keyof typeof SEVERITY_ORDER] < SEVERITY_ORDER[max as keyof typeof SEVERITY_ORDER] ? finding.severity : max;
                    }, findings[0].severity);
                    return new FileItem(relativePath, highestSeverity);
                });

                fileItems.sort((a, b) => SEVERITY_ORDER[a.highestSeverity as keyof typeof SEVERITY_ORDER] - SEVERITY_ORDER[b.highestSeverity as keyof typeof SEVERITY_ORDER]);
                return Promise.resolve(fileItems);
            } else if (this.placeholderMessage) {
                // Show the placeholder message if no results are found
                return Promise.resolve([new PlaceholderItem(this.placeholderMessage)]);
            } else {
                return Promise.resolve([]);
            }
        }
    }
}

class IacProvider implements vscode.TreeDataProvider<FileItem | FindingItem | PlaceholderItem> {
    private _onDidChangeTreeData: vscode.EventEmitter<FileItem | FindingItem | PlaceholderItem | undefined> = new vscode.EventEmitter<FileItem | FindingItem | PlaceholderItem | undefined>();
    readonly onDidChangeTreeData: vscode.Event<FileItem | FindingItem | PlaceholderItem | undefined> = this._onDidChangeTreeData.event;

    private files: Map<string, FindingItem[]> = new Map();
    private placeholderMessage: string | undefined = undefined;
    private scanInProgress: boolean = false; // Track whether a scan is in progress

    refresh(results: any[], workspaceRoot: string) {
        this.files.clear();
        this.placeholderMessage = undefined; // Clear the placeholder message when results are loaded

        results.forEach((result) => {
            const filePath = path.join(workspaceRoot, result.file_path);
            const relativePath = path.relative(workspaceRoot, filePath);

            if (!this.files.has(relativePath)) {
                this.files.set(relativePath, []);
            }
            this.files.get(relativePath)!.push(new FindingItem(
                result.title,
                result.severity,
                result.code_start_line,
                filePath,
                result
            ));
        });

        this._onDidChangeTreeData.fire(undefined);
    }

    setPlaceholderMessage(message: string) {
        this.placeholderMessage = message;
        this._onDidChangeTreeData.fire(undefined); // Refresh the TreeView
    }

    setScanInProgress(inProgress: boolean) {
        this.scanInProgress = inProgress;
        this._onDidChangeTreeData.fire(undefined); // Refresh the TreeView
    }

    getTreeItem(element: FileItem | FindingItem | PlaceholderItem): vscode.TreeItem {
        return element;
    }

    getChildren(element?: FileItem | FindingItem | PlaceholderItem): Thenable<(FileItem | FindingItem | PlaceholderItem)[]> {
        if (element) {
            // Return findings for a file, ordered by severity
            if (element instanceof FileItem) {
                const findings = this.files.get(element.relativePath) || [];
                findings.sort((a, b) => SEVERITY_ORDER[a.severity as keyof typeof SEVERITY_ORDER] - SEVERITY_ORDER[b.severity as keyof typeof SEVERITY_ORDER]);
                return Promise.resolve(findings);
            }
            return Promise.resolve([]);
        } else {
            // Show the scan in progress message if a scan is running
            if (this.scanInProgress) {
                return Promise.resolve([new PlaceholderItem('Scan in progress...')]);
            }

            // Return all files, ordered by the highest severity of their findings
            if (this.files.size > 0) {
                const fileItems = Array.from(this.files.entries()).map(([relativePath, findings]) => {
                    const highestSeverity = findings.reduce((max, finding) => {
                        return SEVERITY_ORDER[finding.severity as keyof typeof SEVERITY_ORDER] < SEVERITY_ORDER[max as keyof typeof SEVERITY_ORDER] ? finding.severity : max;
                    }, findings[0].severity);
                    return new FileItem(relativePath, highestSeverity);
                });

                fileItems.sort((a, b) => SEVERITY_ORDER[a.highestSeverity as keyof typeof SEVERITY_ORDER] - SEVERITY_ORDER[b.highestSeverity as keyof typeof SEVERITY_ORDER]);
                return Promise.resolve(fileItems);
            } else if (this.placeholderMessage) {
                // Show the placeholder message if no results are found
                return Promise.resolve([new PlaceholderItem(this.placeholderMessage)]);
            } else {
                return Promise.resolve([]);
            }
        }
    }
}

class VulnProvider implements vscode.TreeDataProvider<FileItem | FindingItem | PlaceholderItem> {
    private _onDidChangeTreeData: vscode.EventEmitter<FileItem | FindingItem | PlaceholderItem | undefined> = new vscode.EventEmitter<FileItem | FindingItem | PlaceholderItem | undefined>();
    readonly onDidChangeTreeData: vscode.Event<FileItem | FindingItem | PlaceholderItem | undefined> = this._onDidChangeTreeData.event;

    private files: Map<string, FindingItem[]> = new Map();
    private placeholderMessage: string | undefined = undefined;
    private scanInProgress: boolean = false; // Track whether a scan is in progress

    refresh(results: any[], workspaceRoot: string) {
        this.files.clear();
        this.placeholderMessage = undefined; // Clear the placeholder message when results are loaded

        // Process vulnerability findings which have a different structure
        results.forEach((result) => {
            // For vulnerability findings, each path in the paths array is a separate file
            if (result.paths && Array.isArray(result.paths)) {
                result.paths.forEach((filePath: string) => {
                    // Ensure path starts with / for consistency
                    const fullPath = filePath.startsWith('/') ? path.join(workspaceRoot, filePath) : path.join(workspaceRoot, '/' + filePath);
                    const relativePath = path.relative(workspaceRoot, fullPath);
                    // Vulnerabilities don't have line numbers, default to 1
                    const lineNumber = 1;
                    
                    if (!this.files.has(relativePath)) {
                        this.files.set(relativePath, []);
                    }
                    
                    // Create a finding with vulnerability-specific information
                    this.files.get(relativePath)!.push(new FindingItem(
                        `${result.id}: ${result.package}@${result.version}`,
                        result.severity,
                        lineNumber,
                        fullPath,
                        {
                            ...result,
                            // Add display-friendly properties
                            title: `${result.id}: ${result.description}`,
                            description: `${result.description}\n\nPackage: ${result.package}\nVersion: ${result.version}\nFixed in: ${result.fixedVersions || 'N/A'}\nCVSS Score: ${result.CVSSScore || 'N/A'}`,
                            file_path: fullPath
                        }
                    ));
                });
            }
        });

        this._onDidChangeTreeData.fire(undefined);
    }

    setPlaceholderMessage(message: string) {
        this.placeholderMessage = message;
        this._onDidChangeTreeData.fire(undefined); // Refresh the TreeView
    }

    setScanInProgress(inProgress: boolean) {
        this.scanInProgress = inProgress;
        this._onDidChangeTreeData.fire(undefined); // Refresh the TreeView
    }

    getTreeItem(element: FileItem | FindingItem | PlaceholderItem): vscode.TreeItem {
        return element;
    }

    getChildren(element?: FileItem | FindingItem | PlaceholderItem): Thenable<(FileItem | FindingItem | PlaceholderItem)[]> {
        if (element) {
            // Return findings for a file, ordered by severity
            if (element instanceof FileItem) {
                const findings = this.files.get(element.relativePath) || [];
                findings.sort((a, b) => SEVERITY_ORDER[a.severity as keyof typeof SEVERITY_ORDER] - SEVERITY_ORDER[b.severity as keyof typeof SEVERITY_ORDER]);
                return Promise.resolve(findings);
            }
            return Promise.resolve([]);
        } else {
            // Show the scan in progress message if a scan is running
            if (this.scanInProgress) {
                return Promise.resolve([new PlaceholderItem('Scan in progress...')]);
            }

            // Return all files, ordered by the highest severity of their findings
            if (this.files.size > 0) {
                const fileItems = Array.from(this.files.entries()).map(([relativePath, findings]) => {
                    const highestSeverity = findings.reduce((max, finding) => {
                        return SEVERITY_ORDER[finding.severity as keyof typeof SEVERITY_ORDER] < SEVERITY_ORDER[max as keyof typeof SEVERITY_ORDER] ? finding.severity : max;
                    }, findings[0].severity);
                    return new FileItem(relativePath, highestSeverity.toUpperCase());
                });

                fileItems.sort((a, b) => SEVERITY_ORDER[a.highestSeverity as keyof typeof SEVERITY_ORDER] - SEVERITY_ORDER[b.highestSeverity as keyof typeof SEVERITY_ORDER]);
                return Promise.resolve(fileItems);
            } else if (this.placeholderMessage) {
                // Show the placeholder message if no results are found
                return Promise.resolve([new PlaceholderItem(this.placeholderMessage)]);
            } else {
                return Promise.resolve([]);
            }
        }
    }
}

class PlaceholderItem extends vscode.TreeItem {
    constructor(message: string) {
        super(message, vscode.TreeItemCollapsibleState.None);
        this.tooltip = message;
        this.iconPath = new vscode.ThemeIcon('info');
    }
}

class FileItem extends vscode.TreeItem {
    constructor(
        public readonly relativePath: string,
        public readonly highestSeverity: string
    ) {
        super(`${SEVERITY_ICONS[highestSeverity as keyof typeof SEVERITY_ICONS]} ${relativePath}`, vscode.TreeItemCollapsibleState.Collapsed);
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
        super(`${SEVERITY_ICONS[severity as keyof typeof SEVERITY_ICONS]} ${label}`, vscode.TreeItemCollapsibleState.None);
        this.tooltip = `${this.label} - ${this.severity}`;
        this.description = `Line ${line}`;
        this.command = {
            command: 'sentinelone-extension.openFinding',
            title: 'Open Finding',
            arguments: [filePath, line, finding]
        };
    }
}