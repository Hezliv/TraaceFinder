package tracefinder.writing;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;

import tracefinder.model.*;

/**
 * Частина «запис»: перетворює результати аналізу (Findings) на текст звіту.
 * Файлів не чіпає: готовий рядок потім записує ReportWriter.
 * Звіт складається з п'яти розділів: Activity Summary, Flagged Entries,
 * Suspicious Activity by IP, Unknown Patterns та Malformed Lines.
 */
public class ReportFormatter {

    // Формат дати і часу в рядку "Generated"
    private static final DateTimeFormatter FORMATTER = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private Findings results; // результати аналізу, з яких будуємо звіт
    public ReportFormatter(Findings results) {
        this.results = results;
    }

    /**
     * Будує повний текст звіту.
     *
     * @param generatedAt час, який буде написано в рядку "Generated";
     *                    якщо передати null, візьметься поточний час.
     *                    Фіксований час зручний у тестах, щоб звіт завжди був однаковий.
     */
    public String format(LocalDateTime generatedAt) {
        if(generatedAt == null)
            generatedAt = LocalDateTime.now();
        StringBuilder sb = new StringBuilder();

        // Заголовок звіту
        sb.append("=== Log Analysis Report ===\n");
        sb.append("Generated: ").append(generatedAt.format(FORMATTER)).append("\n\n");

        // Розділи йдуть один за одним, між ними порожній рядок ("\n")
        sb.append(formActivitySummary()).append("\n");
        sb.append(formFlaggedEntries()).append("\n");
        sb.append(formSuspiciousActivity()).append("\n");
        sb.append(formUnknownPatterns()).append("\n");
        sb.append(formMalformedStrings());

        return sb.toString();
    }

    /** Розділ «Activity Summary»: скільки записів на кожен рівень (формат "РІВЕНЬ: кількість"). */
    private String formActivitySummary() {
        StringBuilder sb = new StringBuilder();
        sb.append("--- Activity Summary ---\n");
        Map<String, Integer> summary = results.levelCounts();

        // Якщо даних немає, пишемо "None found." замість порожнього розділу
        if (summary.isEmpty()) {
            sb.append("None found.\n");
        } else {
            for (Map.Entry<String, Integer> entry : summary.entrySet()) {
                sb.append(entry.getKey())
                        .append(": ")
                        .append(entry.getValue())
                        .append("\n");
            }
        }
        return sb.toString();
    }

    /** Розділ «Flagged Entries»: відмічені записи у вигляді оригінальних рядків логу. */
    private String formFlaggedEntries() {
        StringBuilder sb = new StringBuilder();
        sb.append("--- Flagged Entries ---\n");
        List<LogEntry> flaggedEntries = results.flagged();

        if (flaggedEntries.isEmpty()) {
            sb.append("None found.\n");
        } else {
            for (LogEntry e : flaggedEntries) {
                // rawLine() — рядок з логу без змін
                sb.append(e.rawLine()).append("\n");
            }
        }
        return sb.toString();
    }

    /** Розділ «Suspicious Activity by IP»: підозрілі IP та загальна кількість їхніх записів. */
    private String formSuspiciousActivity() {
        StringBuilder sb = new StringBuilder();
        sb.append("--- Suspicious Activity by IP ---\n");
        List<IpCount> activity = results.suspiciousIps();

        if (activity.isEmpty()) {
            sb.append("None found.\n");
        } else {
            for (var e : activity) {
                sb.append(e.ip()).append(": ").append(e.count()).append(" entries\n");
            }
        }
        return sb.toString();
    }

    /** Розділ «Unknown Patterns»: записи, чий рівень відсутній у правилах (формат "Line N: рядок"). */
    private String formUnknownPatterns() {
        StringBuilder sb = new StringBuilder();
        sb.append("--- Unknown Patterns ---\n");
        List<UnknownPattern> list = results.unknownPatterns();

        if (list.isEmpty()) {
            sb.append("None found.\n");
        } else {
            for (var e : list) {
                sb.append("Line ").append(e.lineNumber()).append(": ").append(e.content()).append("\n");
            }
        }
        return sb.toString();
    }

    /** Розділ «Malformed Lines»: пошкоджені рядки логу, які не вдалося розібрати (формат "Line N: рядок"). */
    private String formMalformedStrings() {
        StringBuilder sb = new StringBuilder();
        sb.append("--- Malformed Lines ---\n");
        List<MalformedLine> mal = results.malformed();

        if (mal.isEmpty()) {
            sb.append("None found.\n");
        } else {
            for (var e : mal) {
                sb.append("Line ").append(e.lineNumber()).append(": ").append(e.rawLine()).append("\n");
            }
        }
        return sb.toString();
    }
}