package tracefinder.model;

/** Пошкоджений рядок логу: його номер (з 1) і оригінальний текст. */
public record MalformedLine(int lineNumber, String rawLine) {
}
