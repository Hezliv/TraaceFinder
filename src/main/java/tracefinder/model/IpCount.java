package tracefinder.model;

/** IP-адреса та загальна кількість її записів у логу. */
public record IpCount(String ip, int count) {
}
