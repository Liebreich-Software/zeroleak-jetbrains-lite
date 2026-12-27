package com.liebreichsoftware.zeroleak.intellij;

import com.intellij.ide.BrowserUtil;
import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.fileEditor.OpenFileDescriptor;
import com.intellij.openapi.project.DumbAware;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.vfs.LocalFileSystem;
import com.intellij.openapi.vfs.VirtualFile;
import com.intellij.openapi.wm.ToolWindow;
import com.intellij.openapi.wm.ToolWindowFactory;
import com.intellij.ui.components.JBScrollPane;
import com.intellij.ui.content.Content;
import com.intellij.ui.content.ContentFactory;
import com.intellij.ui.table.JBTable;
import com.liebreichsoftware.zeroleak.domain.ScanFinding;
import com.liebreichsoftware.zeroleak.domain.Severity;
import org.jetbrains.annotations.NotNull;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Tool Window summarizing zero-plaintext project audit findings with 1-click audit execution
 * and double-click navigation to exact file:line locations.
 */
public final class ZeroLeakToolWindowFactory implements ToolWindowFactory, DumbAware {

    public static final String NIS2_AUDIT_199_URL =
            "https://liebreichsoftware.com/tools/de/audit-beauftragen/?paket=nis2-199&src=jb-zl-lite";
    public static final String QUICK_FIX_39_URL =
            "https://liebreichsoftware.com/tools/de/audit-beauftragen/?paket=quick-fix-39&src=jb-zl-lite";

    private static final String[] COLUMNS = {
            "Severity",
            "Category",
            "Rule",
            "File",
            "Line",
            "Masked Preview (Zero Plaintext)",
            "HMAC-SHA256"
    };

    @Override
    public void createToolWindowContent(@NotNull Project project, @NotNull ToolWindow toolWindow) {
        JPanel root = new JPanel(new BorderLayout(8, 8));

        JPanel topBar = new JPanel(new BorderLayout(8, 0));
        JLabel statusLabel = new JLabel("ZeroLeak Secret & PII Guard Lite (Free · 100% Local Zero-Egress) | Click 'Run Project Audit' to scan.");
        JPanel buttonBar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 2));
        JButton runAuditButton = new JButton("Run Project Audit & Export GDPR CSV");
        runAuditButton.addActionListener(e -> ProjectAuditAction.runProjectAudit(project));
        JButton proButton = new JButton("ZeroLeak Pro (Teams)");
        proButton.addActionListener(e -> BrowserUtil.browse(
                "https://plugins.jetbrains.com/plugin/37129-zeroleak-secret--pii-guard"
        ));
        JButton webToolsButton = new JButton("Compliance Suite");
        webToolsButton.addActionListener(e -> BrowserUtil.browse(
                "https://liebreichsoftware.com/apps/#jetbrains-marketplace"
        ));
        buttonBar.add(runAuditButton);
        buttonBar.add(proButton);
        buttonBar.add(webToolsButton);

        topBar.add(statusLabel, BorderLayout.CENTER);
        topBar.add(buttonBar, BorderLayout.EAST);

        DefaultTableModel tableModel = new DefaultTableModel(COLUMNS, 0) {
            private static final long serialVersionUID = 1L;

            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };

        JBTable table = new JBTable(tableModel);
        table.setAutoCreateRowSorter(true);

        List<ScanFinding> displayedFindings = new ArrayList<>();

        table.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() != 2) {
                    return;
                }
                int viewRow = table.getSelectedRow();
                if (viewRow < 0) {
                    return;
                }
                int modelRow = table.convertRowIndexToModel(viewRow);
                if (modelRow < 0 || modelRow >= displayedFindings.size()) {
                    return;
                }
                ScanFinding finding = displayedFindings.get(modelRow);
                navigateToFinding(project, finding);
            }
        });

        JPanel findingBridgeBar = new JPanel(new BorderLayout(8, 0));
        findingBridgeBar.setBorder(BorderFactory.createEmptyBorder(4, 6, 4, 6));
        JLabel findingBridgeLabel = new JLabel(
                "Secret / PII findings detected. Optional click-only checks (zero automatic network calls):"
        );
        JPanel findingBridgeBtns = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        JButton nis2Btn = new JButton("NIS2/Security Check (€199)");
        nis2Btn.setToolTipText(
                "Optional NIS2 & security baseline audit (€199 — Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.)"
        );
        JButton quickFixBtn = new JButton("Quick-Fix Check (€39)");
        quickFixBtn.setToolTipText(
                "Optional targeted quick-fix check (€39 — Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.)"
        );
        nis2Btn.addActionListener(e -> BrowserUtil.browse(NIS2_AUDIT_199_URL));
        quickFixBtn.addActionListener(e -> BrowserUtil.browse(QUICK_FIX_39_URL));
        findingBridgeBtns.add(quickFixBtn);
        findingBridgeBtns.add(nis2Btn);
        findingBridgeBar.add(findingBridgeLabel, BorderLayout.CENTER);
        findingBridgeBar.add(findingBridgeBtns, BorderLayout.EAST);
        findingBridgeBar.setVisible(false);

        table.getSelectionModel().addListSelectionListener(ev -> {
            if (ev.getValueIsAdjusting()) {
                return;
            }
            int viewRow = table.getSelectedRow();
            if (viewRow < 0) {
                return;
            }
            int modelRow = table.convertRowIndexToModel(viewRow);
            if (modelRow >= 0 && modelRow < displayedFindings.size()) {
                ScanFinding sel = displayedFindings.get(modelRow);
                findingBridgeLabel.setText("Selected [" + sel.ruleName() + "] — optional click-only checks (0 automatic network calls):");
            }
        });

        root.add(topBar, BorderLayout.NORTH);
        root.add(new JBScrollPane(table), BorderLayout.CENTER);
        root.add(findingBridgeBar, BorderLayout.SOUTH);

        Runnable render = () -> {
            ZeroLeakAuditService.AuditSnapshot snap = ZeroLeakAuditService.getInstance(project).getLatestSnapshot();
            tableModel.setRowCount(0);
            displayedFindings.clear();
            displayedFindings.addAll(snap.findings());

            long critical = snap.findings().stream().filter(f -> f.severity() == Severity.CRITICAL).count();
            long high = snap.findings().stream().filter(f -> f.severity() == Severity.HIGH).count();
            long medium = snap.findings().stream().filter(f -> f.severity() == Severity.MEDIUM).count();

            for (ScanFinding f : snap.findings()) {
                tableModel.addRow(new Object[]{
                        f.severity().name(),
                        f.category().name(),
                        f.ruleName(),
                        f.relativePath(),
                        f.lineNumber(),
                        f.maskedPreview(),
                        f.findingHash().substring(0, Math.min(12, f.findingHash().length()))
                });
            }

            if (snap.generatedAtIso().isEmpty()) {
                findingBridgeBar.setVisible(false);
                statusLabel.setText("ZeroLeak Secret & PII Guard Lite (Free · 100% Local Zero-Egress) | Ready.");
            } else {
                String shortSeal = snap.sealSha256().length() >= 12
                        ? snap.sealSha256().substring(0, 12)
                        : snap.sealSha256();
                statusLabel.setText("Files: " + snap.scannedFileCount()
                        + " | Findings: " + snap.findings().size()
                        + " (Critical: " + critical + ", High: " + high + ", Medium: " + medium + ")"
                        + " | Seal SHA-256: " + shortSeal + "...");
                if (!snap.findings().isEmpty()) {
                    findingBridgeLabel.setText("Found " + snap.findings().size()
                            + " secret / PII finding(s) (Critical: " + critical + ", High: " + high
                            + "). Optional click-only checks (0 automatic network calls):");
                    findingBridgeBar.setVisible(true);
                } else {
                    findingBridgeBar.setVisible(false);
                }
            }
        };

        ZeroLeakAuditService service = ZeroLeakAuditService.getInstance(project);
        service.addListener(snapshot -> ApplicationManager.getApplication().invokeLater(render));
        render.run();

        Content content = ContentFactory.getInstance().createContent(root, "Audit Summary", false);
        toolWindow.getContentManager().addContent(content);
    }

    private static void navigateToFinding(Project project, ScanFinding finding) {
        String basePath = project.getBasePath();
        if (basePath == null || basePath.isBlank()) {
            return;
        }
        Path fullPath = Path.of(basePath, finding.relativePath());
        VirtualFile vFile = LocalFileSystem.getInstance().findFileByNioFile(fullPath);
        if (vFile != null && vFile.isValid()) {
            int line = Math.max(0, finding.lineNumber() - 1);
            int col = Math.max(0, finding.columnStart() - 1);
            new OpenFileDescriptor(project, vFile, line, col).navigate(true);
        }
    }
}
