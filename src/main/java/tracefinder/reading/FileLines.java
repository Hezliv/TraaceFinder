package tracefinder.reading;

import tracefinder.TraceFinderException;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/** Читає текстовий файл у список рядків; усі проблеми з файлом перетворює на зрозуміле повідомлення. */
final class FileLines {
    private FileLines() {
    }

    /**
     * @param what короткий опис файлу для повідомлень про помилки, наприклад "Log file"
     */
    static List<String> read(Path path, String what) throws TraceFinderException {
        if (!Files.exists(path)) {
            throw new TraceFinderException(what + " '" + path + "' does not exist.");
        }
        if (!Files.isRegularFile(path)) {
            throw new TraceFinderException(what + " '" + path + "' is not a regular file.");
        }
        if (!Files.isReadable(path)) {
            throw new TraceFinderException(what + " '" + path + "' cannot be read (permission denied).");
        }
        // InputStreamReader замінює некоректні байти замість того, щоб падати,
        // тому один «дивний» байт у великому логу не зупиняє весь аналіз.
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(Files.newInputStream(path), StandardCharsets.UTF_8))) {
            List<String> lines = new ArrayList<>();
            String line;
            while ((line = reader.readLine()) != null) {
                lines.add(line);
            }
            return lines;
        } catch (IOException e) {
            throw new TraceFinderException(what + " '" + path + "' cannot be read: " + e.getMessage());
        }
    }
}
