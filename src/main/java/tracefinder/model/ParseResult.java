package tracefinder.model;

import java.util.List;

/** Результат частини «читання»: коректні записи та записані пошкоджені рядки. */
public record ParseResult(List<LogEntry> entries, List<MalformedLine> malformed) {
}
