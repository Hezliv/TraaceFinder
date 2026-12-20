package tracefinder;

import tracefinder.model.Findings;
import tracefinder.model.ParseResult;
import tracefinder.model.Rulebook;
import tracefinder.processing.Analyzer;
import tracefinder.reading.LogReader;
import tracefinder.reading.RulebookReader;
import tracefinder.writing.ReportFormatter;
import tracefinder.writing.ReportWriter;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;

/**
 * Оркестратор. Читання, обробка і запис нічого не знають одне про одне:
 * лише main викликає кожну частину і передає результат однієї до наступної.
 */
public final class Main {
    private static final String USAGE = "Usage: java -jar tracefinder.jar <log file> <rulebook csv> <report file>";

    private Main() {
    }

    public static void main(String[] args) {
        int exitCode = run(args, System.out, System.err);
        if (exitCode != 0) {
            System.exit(exitCode); // ненульовий код виходу означає для системи, що програма завершилась помилкою
        }
    }

    /** Виконує програму і повертає код виходу: 0 — успіх, 1 — програма зупинилась через помилку. */
    static int run(String[] args, PrintStream out, PrintStream err) {
        // Помилка 1: неправильна кількість аргументів
        if (args.length != 3) {
            err.println("Error: expected 3 arguments but got " + args.length + ".");
            err.println(USAGE);
            return 1;
        }
        try {
            // Шляхи беремо з аргументів, нічого не прописуємо в коді. Порядок: лог, правила, звіт
            Path logPath = Path.of(args[0]);
            Path rulebookPath = Path.of(args[1]);
            Path reportPath = Path.of(args[2]);

            // 1. Читання (помилки з правилами чи логом зупиняють програму)
            Rulebook rulebook = RulebookReader.read(rulebookPath);
            ParseResult parsed = LogReader.read(logPath);
            rejectOverwritingInput(reportPath, logPath, rulebookPath);

            // 2. Обробка: Analyzer отримує розібраний лог і правила, повертає Findings
            Findings findings = new Analyzer(parsed, rulebook).analyze();

            // 3. Запис: форматуємо текст і записуємо у файл.
            // Пошкоджені рядки тепер лежать усередині Findings, окремо їх передавати не треба
            String report = new ReportFormatter(findings).format(LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS));
            try {
                new ReportWriter().write(reportPath, report);
            } catch (IOException e) {
                throw new TraceFinderException("Report file '" + reportPath
                        + "' cannot be created or written to ("
                        + e.getClass().getSimpleName()
                        + (e.getMessage() == null ? "" : ": " + e.getMessage()) + ").");
            }
            out.println("Report written to " + reportPath + " (" + parsed.entries().size()
                    + " entries analysed, " + parsed.malformed().size() + " malformed lines recorded).");
            return 0;
        } catch (TraceFinderException e) {
            err.println("Error: " + e.getMessage());
            return 1;
        } catch (InvalidPathException e) {
            err.println("Error: invalid file path: " + e.getMessage());
            return 1;
        }
    }

    /** Захист вхідних файлів: звіт не має перезаписати лог або файл правил. */
    private static void rejectOverwritingInput(Path reportPath, Path... inputs) throws TraceFinderException {
        try {
            if (!Files.exists(reportPath)) {
                return; // файлу ще немає, перезаписувати нічого
            }
            for (Path input : inputs) {
                if (Files.isSameFile(reportPath, input)) {
                    throw new TraceFinderException("Report path '" + reportPath
                            + "' is the same file as input '" + input + "'. Choose a different report path.");
                }
            }
        } catch (IOException e) {
            // Не вдалося порівняти файли; справжню проблему покаже крок запису
        }
    }
}
