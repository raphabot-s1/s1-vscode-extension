import * as vscode from 'vscode';
import * as path from 'path';
import * as fs from 'fs';
import { exec } from 'child_process';

export function activate(context: vscode.ExtensionContext) {
    const secretsProvider = new SecretsProvider();
    vscode.window.registerTreeDataProvider('secretsView', secretsProvider);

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
            fs.mkdirSync(path.dirname(outputFile)), { recursive: true };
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
    vscode.commands.registerCommand('new-s1-extension.openFinding', (filePath: string, line: number) => {
        openFileAtLine(filePath, line);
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

    diagnosticMap.forEach((diags, file) => {
        diagnostics.set(vscode.Uri.file(file), diags);
    });
}

// Open file and navigate to line
function openFileAtLine(filePath: string, line: number) {
    const uri = vscode.Uri.file(filePath);
    vscode.workspace.openTextDocument(uri).then((document) => {
        vscode.window.showTextDocument(document).then((editor) => {
            const position = new vscode.Position(line - 1, 0);
            editor.revealRange(new vscode.Range(position, position), vscode.TextEditorRevealType.InCenter);
            editor.selection = new vscode.Selection(position, position);
        });
    });
}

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
                filePath
            ));
        });

        this._onDidChangeTreeData.fire(undefined);
    }

    getTreeItem(element: FileItem | FindingItem): vscode.TreeItem {
        return element;
    }

    getChildren(element?: FileItem | FindingItem): Thenable<(FileItem | FindingItem)[]> {
        if (element) {
            // Return findings for a file
            if (element instanceof FileItem) {
                return Promise.resolve(this.files.get(element.relativePath) || []);
            }
            return Promise.resolve([]);
        } else {
            // Return all files
            return Promise.resolve(Array.from(this.files.keys()).map(relativePath => new FileItem(relativePath)));
        }
    }
}

class FileItem extends vscode.TreeItem {
    constructor(
        public readonly relativePath: string
    ) {
        super(relativePath, vscode.TreeItemCollapsibleState.Collapsed);
        this.tooltip = relativePath;
        this.iconPath = vscode.ThemeIcon.File;
    }
}

class FindingItem extends vscode.TreeItem {
    constructor(
        public readonly label: string,
        public readonly severity: string,
        public readonly line: number,
        public readonly filePath: string
    ) {
        super(label, vscode.TreeItemCollapsibleState.None);
        this.tooltip = `${this.label} - ${this.severity}`;
        this.description = `Line ${line}`;
        this.iconPath = new vscode.ThemeIcon('warning');
        this.command = {
            command: 'new-s1-extension.openFinding',
            title: 'Open Finding',
            arguments: [filePath, line]
        };
    }
}