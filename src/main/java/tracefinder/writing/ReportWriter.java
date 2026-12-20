package tracefinder.writing;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Частина «запис»: зберігає готовий текст звіту у файл.
 * Сама нічого не форматує: текст їй віддає ReportFormatter.
 */
public class ReportWriter {

    /**
     * Записує текст у файл. Якщо файл уже існує, він буде перезаписаний.
     *
     * @param outputPath шлях до файлу звіту
     * @param content    готовий текст звіту
     * @throws IOException якщо файл не вдалося створити чи записати
     */
    public void write(Path outputPath, String content) throws IOException {
        // Якщо у шляху є папка (наприклад out/report.txt), а її ще немає, створюємо її.
        // getParent() повертає null, коли вказано лише ім'я файлу (report.txt): тоді папка не потрібна.
        if(outputPath.getParent() != null) {
            Files.createDirectories(outputPath.getParent());
        }
        // writeString записує текст у кодуванні UTF-8
        Files.writeString(outputPath, content);
    }
}