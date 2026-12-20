package tracefinder;

/**
 * Помилка, після якої програма має зупинитися.
 * Повідомлення пишемо для людини: що саме пішло не так і де.
 */
public class TraceFinderException extends Exception {
    public TraceFinderException(String message) {
        super(message);
    }
}
