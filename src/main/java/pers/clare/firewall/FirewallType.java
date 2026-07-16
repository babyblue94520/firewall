package pers.clare.firewall;
/**
 * Parse result type
 */
public class FirewallType {
	public static final int DEFEND_PATH_DENIED = -3;
	public static final int CROSS_ORIGIN_DENIED = -2;
	public static final int DENIED = -1;
	public static final int ALLOWED = 0;
	public static final int CROSS_ORIGIN_ALLOWED = 1;
	public static final int IGNORED_PATH_ALLOWED = 2;
	public static final int IGNORED_PATH_CROSS_ORIGIN_ALLOWED = 3;
}
