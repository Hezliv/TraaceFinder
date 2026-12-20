package tracefinder.writing;

import static org.junit.jupiter.api.Assertions.*;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import tracefinder.model.*;
/**
 * Юніт-тести для класу ReportFormatter.
 * Перевіряють коректність форматування тексту звіту, порядок розділів
 * та обробку порожніх результатів аналізу.
 */
class ReportFormatterTest {

    // Фіксована дата й час для тестів, щоб рядок "Generated" був завжди
    // передбачуваним
    private static final LocalDateTime FIXED_TIME = LocalDateTime.of(2024, 3, 15, 9, 0, 0);

    /**
     * Перевіряє повний звіт із заповненими даними в усіх п'яти розділах.
     * Формат виводу має точно відповідати шаблону з технічного завдання.
     */
    @Test
    void shouldFormatFullReportMatchingSpecificationLayout() {
        // 1. Підготовка тестових даних
        Map<String, Integer> levelCounts = new LinkedHashMap<>();
        levelCounts.put("INFO", 42);
        levelCounts.put("WARN", 15);
        levelCounts.put("ERROR", 3);
        levelCounts.put("ALERT", 1);

        // Створюємо список підозрілих записів (відсортований за важливістю)
        List<LogEntry> flagged = List.of(
                new LogEntry(
                        10,
                        LocalDateTime.of(2024, 3, 15, 2, 16, 2),
                        "ALERT",
                        "203.0.113.42",
                        "/etc/passwd",
                        "read",
                        "2024-03-15 02:16:02 | ALERT | 203.0.113.42  | /etc/passwd   | read"),
                new LogEntry(
                        5,
                        LocalDateTime.of(2024, 3, 15, 2, 14, 33),
                        "WARN",
                        "203.0.113.42",
                        "/login",
                        "failed",
                        "2024-03-15 02:14:33 | WARN  | 203.0.113.42  | /login        | failed"));
        // Список підозрілих IP-адрес із загальною кількістю їхніх записів
        List<IpCount> suspiciousIps = List.of(
                new IpCount("203.0.113.42", 8),
                new IpCount("198.51.100.7", 2));

        // Записи з невідомими рівнями логування
        List<UnknownPattern> unknownPatterns = List.of(
                new UnknownPattern(89, "2024-03-15 03:42:11 | CRIT  | 203.0.113.42 | /admin | escalated"));

        // Пошкоджені рядки, які парсер не зміг розібрати
        List<MalformedLine> malformed = List.of(
                new MalformedLine(23, "2024-03-15 02:17:00 | WARN | 203.0.113.42 | /login"));

        Findings findings = new Findings(levelCounts, flagged, suspiciousIps, unknownPatterns, malformed);
        ReportFormatter formatter = new ReportFormatter(findings);

        // 2. Виклик методу форматування
        String report = formatter.format(FIXED_TIME);

        // 3. Перевірка, що згенерований текст збігається з еталоном
        String expected = """
                === Log Analysis Report ===
                Generated: 2024-03-15 09:00:00

                --- Activity Summary ---
                INFO: 42
                WARN: 15
                ERROR: 3
                ALERT: 1

                --- Flagged Entries ---
                2024-03-15 02:16:02 | ALERT | 203.0.113.42  | /etc/passwd   | read
                2024-03-15 02:14:33 | WARN  | 203.0.113.42  | /login        | failed

                --- Suspicious Activity by IP ---
                203.0.113.42: 8 entries
                198.51.100.7: 2 entries

                --- Unknown Patterns ---
                Line 89: 2024-03-15 03:42:11 | CRIT  | 203.0.113.42 | /admin | escalated

                --- Malformed Lines ---
                Line 23: 2024-03-15 02:17:00 | WARN | 203.0.113.42 | /login
                """;

        assertEquals(expected, report);
    }

    /**
     * Перевіряє вимогу ТЗ: якщо даних немає, усі п'ять заголовків розділів
     * все одно мають з'явитися у звіті з рядком "None found.".
     */
    @Test
    void shouldRenderAllFiveSectionsWithNoneFoundWhenDataIsEmpty() {
        Findings emptyFindings = new Findings(
                Map.of(),
                List.of(),
                List.of(),
                List.of(),
                List.of());
        ReportFormatter formatter = new ReportFormatter(emptyFindings);

        String report = formatter.format(FIXED_TIME);

        String expected = """
                === Log Analysis Report ===
                Generated: 2024-03-15 09:00:00

                --- Activity Summary ---
                None found.

                --- Flagged Entries ---
                None found.

                --- Suspicious Activity by IP ---
                None found.

                --- Unknown Patterns ---
                None found.

                --- Malformed Lines ---
                None found.
                """;

        assertEquals(expected, report);
    }

    /**
     * Перевіряє суворий порядок розташування п'яти розділів у тексті звіту.
     */
    @Test
    void shouldPreserveStrictSectionOrder() {
        Findings emptyFindings = new Findings(Map.of(), List.of(), List.of(), List.of(), List.of());
        ReportFormatter formatter = new ReportFormatter(emptyFindings);

        String report = formatter.format(FIXED_TIME);

        // індекс кожного наступного заголовка має бути більшим за попередній
        int idxSummary = report.indexOf("--- Activity Summary ---");
        int idxFlagged = report.indexOf("--- Flagged Entries ---");
        int idxSuspicious = report.indexOf("--- Suspicious Activity by IP ---");
        int idxUnknown = report.indexOf("--- Unknown Patterns ---");
        int idxMalformed = report.indexOf("--- Malformed Lines ---");

        assertTrue(idxSummary >= 0);
        assertTrue(idxSummary < idxFlagged);
        assertTrue(idxFlagged < idxSuspicious);
        assertTrue(idxSuspicious < idxUnknown);
        assertTrue(idxUnknown < idxMalformed);
    }

    /**
     * Перевіряє, що при передачі null замість дати метод підставляє поточний час,
     * а не виводить рядок "Generated: null" і не падає з NullPointerException.
     */
    @Test
    void shouldUseCurrentTimestampWhenNullIsPassed() {
        Findings emptyFindings = new Findings(Map.of(), List.of(), List.of(), List.of(), List.of());
        ReportFormatter formatter = new ReportFormatter(emptyFindings);

        String report = formatter.format(null);

        assertTrue(report.startsWith("=== Log Analysis Report ===\nGenerated: "));
        assertFalse(report.contains("Generated: null"));
    }
}