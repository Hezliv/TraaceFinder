package tracefinder.reading;

import tracefinder.TraceFinderException;
import tracefinder.model.ParseResult;

import java.nio.file.Path;

/** Частина «читання» для файлу логу: читання файлу + розбір рядків. */
public final class LogReader {
    private LogReader() {
    }

    public static ParseResult read(Path logPath) throws TraceFinderException {
        return LogParser.parseLines(FileLines.read(logPath, "Log file"));
    }
}
