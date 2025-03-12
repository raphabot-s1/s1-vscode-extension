import * as vscode from 'vscode';
import * as path from 'path';
import * as fs from 'fs';
import { exec } from 'child_process';

export function activate(context: vscode.ExtensionContext) {
    const secretsProvider = new SecretsProvider();
    vscode.window.registerTreeDataProvider('secretsView', secretsProvider);

    // Command to manually trigger the scan
    let disposable = vscode.commands.registerCommand('new-s1-extension.scan', (fileUri: vscode.Uri | undefined) => {
        // If fileUri is undefined, try to get the active text editor's file
        if (!fileUri && vscode.window.activeTextEditor) {
            fileUri = vscode.window.activeTextEditor.document.uri;
        }

        // If still no fileUri, show an error
        if (!fileUri) {
            vscode.window.showErrorMessage('No file or folder selected for scanning.');
            return;
        }

        // Get the root path of the workspace
        const workspaceFolders = vscode.workspace.workspaceFolders;
        if (!workspaceFolders || workspaceFolders.length === 0) {
            vscode.window.showErrorMessage('No workspace folder is open.');
            return;
        }
        const workspaceRoot = workspaceFolders[0].uri.fsPath;

        // Define the output file path in the .s1 folder in the workspace root
        const outputFile = path.join(workspaceRoot, '.s1', 'secrets-results.json');

        // Ensure the .s1 directory exists
        if (!fs.existsSync(path.dirname(outputFile))) {
            fs.mkdirSync(path.dirname(outputFile), { recursive: true });
        }

        // Execute the s1-cns-cli command
        exec(`/Users/raphael.bottino/.venv/bin/s1-cns-cli --output-format JSON --output-file ${outputFile} scan secret --skip-path ".s1/" -d ${workspaceRoot}`, (error, stdout, stderr) => {
            // if (error) {
            //     vscode.window.showErrorMessage(`Error: ${stderr}`);
            //     return;
            // }

            // Read and parse the results
            fs.readFile(outputFile, 'utf8', (err, data) => {
                if (err) {
                    vscode.window.showErrorMessage(`Error reading results: ${err.message}`);
                    return;
                }

                const results = JSON.parse(data);
                secretsProvider.refresh(results);

                // Create diagnostics for findings
                const diagnostics = vscode.languages.createDiagnosticCollection('secrets');
                const diagnosticMap = new Map<string, vscode.Diagnostic[]>();

                results.forEach((result: any) => {
                    const filePath = path.join(workspaceRoot, result.filePath);
                    const diagnostic = new vscode.Diagnostic(
                        new vscode.Range(result.detectedSecret.primaryComponentLine - 1, 0, result.detectedSecret.primaryComponentLine - 1, 100),
                        `Secret detected: ${result.title}`,
                        vscode.DiagnosticSeverity.Warning
                    );

                    if (!diagnosticMap.has(filePath)) {
                        diagnosticMap.set(filePath, []);
                    }
                    diagnosticMap.get(filePath)!.push(diagnostic);
                });

                // Apply diagnostics to the files
                diagnosticMap.forEach((diags, file) => {
                    diagnostics.set(vscode.Uri.file(file), diags);
                });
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
}

class SecretsProvider implements vscode.TreeDataProvider<SecretItem> {
    private _onDidChangeTreeData: vscode.EventEmitter<SecretItem | undefined> = new vscode.EventEmitter<SecretItem | undefined>();
    readonly onDidChangeTreeData: vscode.Event<SecretItem | undefined> = this._onDidChangeTreeData.event;

    private secrets: any[] = [];

    refresh(secrets: any[]) {
        this.secrets = secrets;
        this._onDidChangeTreeData.fire(undefined);
    }

    getTreeItem(element: SecretItem): vscode.TreeItem {
        return element;
    }

    getChildren(element?: SecretItem): Thenable<SecretItem[]> {
        if (element) {
            return Promise.resolve([]);
        } else {
            return Promise.resolve(this.secrets.map(secret => new SecretItem(secret.title, secret.severity, secret.filePath)));
        }
    }
}

class SecretItem extends vscode.TreeItem {
    constructor(
        public readonly label: string,
        public readonly severity: string,
        public readonly filePath: string
    ) {
        super(label, vscode.TreeItemCollapsibleState.None);
        this.tooltip = `${this.label} - ${this.severity}`;
        this.description = this.filePath;
    }
}