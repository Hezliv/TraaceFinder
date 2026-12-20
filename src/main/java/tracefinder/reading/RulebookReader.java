package tracefinder.reading;

import tracefinder.TraceFinderException;
import tracefinder.model.Rulebook;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Частина «читання» для CSV-правил: заголовок level,severity_score і по одному рівню в рядку. */
public final class RulebookReader {
    private static final String BOM = "\uFEFF"; // невидимий маркер на початку деяких UTF-8 файлів

    private RulebookReader() {
    }

    public static Rulebook read(Path rulebookPath) throws TraceFinderException {
        List<String> lines = FileLines.read(rulebookPath, "Rulebook file");
        try {
            return parse(lines);
        } catch (TraceFinderException e) {
            // додаємо шлях до файлу, щоб було видно, де саме проблема
            throw new TraceFinderException("Rulebook file '" + rulebookPath + "' is not valid: " + e.getMessage());
        }
    }

    /** Розбирає рядки CSV. Чиста логіка: її використовують read() і тести. */
    public static Rulebook parse(List<String> lines) throws TraceFinderException {
        if (lines.isEmpty()) {
            throw new TraceFinderException("the file is empty, expected header 'level,severity_score'.");
        }
        String header = lines.get(0).startsWith(BOM) ? lines.get(0).substring(1) : lines.get(0);
        String[] headerColumns = header.split(",", -1);
        if (headerColumns.length != 2
                || !headerColumns[0].trim().equals("level")
                || !headerColumns[1].trim().equals("severity_score")) {
            throw new TraceFinderException("line 1: expected header 'level,severity_score' but found '"
                    + header + "'.");
        }

        Map<String, Integer> scores = new LinkedHashMap<>();
        for (int i = 1; i < lines.size(); i++) {
            int lineNumber = i + 1;
            String line = lines.get(i);
            if (line.isBlank()) {
                continue; // порожні рядки в правилах ігноруємо
            }
            String[] columns = line.split(",", -1);
            if (columns.length != 2) {
                throw new TraceFinderException("line " + lineNumber + ": expected 2 columns but found "
                        + columns.length + " ('" + line + "').");
            }
            String level = columns[0].trim();
            if (level.isEmpty()) {
                throw new TraceFinderException("line " + lineNumber + ": the level is empty.");
            }
            int score;
            try {
                score = Integer.parseInt(columns[1].trim());
            } catch (NumberFormatException e) {
                throw new TraceFinderException("line " + lineNumber + ": severity_score '"
                        + columns[1].trim() + "' is not a whole number.");
            }
            // putIfAbsent повертає не null, якщо такий рівень уже був
            if (scores.putIfAbsent(level, score) != null) {
                throw new TraceFinderException("line " + lineNumber + ": level '" + level
                        + "' is defined more than once.");
            }
        }
        return new Rulebook(scores);
    }
}
