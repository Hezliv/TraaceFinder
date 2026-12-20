package tracefinder.reading;

import tracefinder.model.LogEntry;
import tracefinder.model.MalformedLine;
import tracefinder.model.ParseResult;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.format.ResolverStyle;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** Перетворює рядки логу на записи. Чиста логіка: без роботи з файлами. */
public final class LogParser {
    private static final int FIELD_COUNT = 5;
    // STRICT і "uuuu" потрібні, щоб неможливі дати (наприклад 2024-02-30) відхилялися
    private static final DateTimeFormatter TIMESTAMP =
            DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm:ss").withResolverStyle(ResolverStyle.STRICT);

    private LogParser() {
    }

    /**
     * Розбирає один рядок.
     *
     * @return запис або порожньо, якщо рядок пошкоджений: порожній, не 5 полів,
     * інший роздільник чи нечитабельний час
     */
    public static Optional<LogEntry> parseLine(int lineNumber, String line) {
        if (line == null || line.isBlank()) {
            return Optional.empty();
        }
        // -1 залишає порожні поля наприкінці, щоб кількість полів рахувалася чесно
        String[] fields = line.split("\\|", -1);
        if (fields.length != FIELD_COUNT) {
            return Optional.empty();
        }
        LocalDateTime timestamp;
        try {
            timestamp = LocalDateTime.parse(fields[0].trim(), TIMESTAMP);
        } catch (DateTimeParseException e) {
            return Optional.empty();
        }
        // trim() прибирає зайві пробіли навколо полів, а оригінальний рядок зберігаємо як є
        return Optional.of(new LogEntry(lineNumber, timestamp, fields[1].trim(), fields[2].trim(),
                fields[3].trim(), fields[4].trim(), line));
    }

    /** Розбирає всі рядки; пошкоджені записує (номер + текст), пропускає і йде далі. */
    public static ParseResult parseLines(List<String> lines) {
        List<LogEntry> entries = new ArrayList<>();
        List<MalformedLine> malformed = new ArrayList<>();
        for (int i = 0; i < lines.size(); i++) {
            int lineNumber = i + 1; // нумерація з 1, враховує порожні та пошкоджені рядки
            String line = lines.get(i);
            Optional<LogEntry> entry = parseLine(lineNumber, line);
            if (entry.isPresent()) {
                entries.add(entry.get());
            } else {
                malformed.add(new MalformedLine(lineNumber, line));
            }
        }
        return new ParseResult(entries, malformed);
    }
}
