package com.liebreichsoftware.zeroleak.intellij;

import com.intellij.codeInspection.LocalQuickFix;
import com.intellij.codeInspection.ProblemDescriptor;
import com.intellij.openapi.editor.Document;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.util.TextRange;
import com.intellij.psi.PsiDocumentManager;
import com.intellij.psi.PsiElement;
import com.intellij.psi.PsiFile;
import com.liebreichsoftware.zeroleak.domain.RuleId;
import org.jetbrains.annotations.NotNull;

/**
 * 1-click Quick-Fix (Alt+Enter) replacing a single exposed secret or EU PII span
 * with its structured placeholder (e.g., {@code [REDACTED:IBAN]}, {@code [REDACTED:AWS_KEY]})
 * while keeping surrounding syntax, quotes, and indentation intact.
 */
public final class RedactSecretQuickFix implements LocalQuickFix {

    private final RuleId ruleId;
    private final String placeholder;

    public RedactSecretQuickFix(@NotNull RuleId ruleId, @NotNull String placeholder) {
        this.ruleId = ruleId;
        this.placeholder = placeholder;
    }

    @Override
    public @NotNull String getName() {
        return "Redact " + ruleId.displayName() + " -> " + placeholder;
    }

    @Override
    public @NotNull String getFamilyName() {
        return "ZeroLeak: Redact exposed secret or EU PII";
    }

    @Override
    public void applyFix(@NotNull Project project, @NotNull ProblemDescriptor descriptor) {
        PsiElement element = descriptor.getPsiElement();
        if (element == null) {
            return;
        }
        PsiFile psiFile = element.getContainingFile();
        if (psiFile == null) {
            return;
        }
        PsiDocumentManager docManager = PsiDocumentManager.getInstance(project);
        Document document = docManager.getDocument(psiFile);
        if (document == null || !document.isWritable()) {
            return;
        }

        TextRange range = descriptor.getTextRangeInElement();
        if (range == null) {
            range = element.getTextRange();
        } else {
            int baseOffset = element.getTextRange().getStartOffset();
            range = TextRange.create(baseOffset + range.getStartOffset(), baseOffset + range.getEndOffset());
        }

        int start = range.getStartOffset();
        int end = range.getEndOffset();
        if (start < 0 || end > document.getTextLength() || start >= end) {
            return;
        }

        document.replaceString(start, end, placeholder);
        docManager.commitDocument(document);
    }
}
