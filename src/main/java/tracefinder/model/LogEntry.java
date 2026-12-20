package tracefinder.model;

import java.time.LocalDateTime;

/**
 * Один коректно розібраний рядок логу.
 * rawLine — оригінальний рядок без змін (саме його ми виводимо у звіті).
 * lineNumber — номер рядка у файлі, починаючи з 1.
 */
public record LogEntry(int lineNumber, LocalDateTime timestamp, String level,
                       String ip, String target, String action, String rawLine) {
}
