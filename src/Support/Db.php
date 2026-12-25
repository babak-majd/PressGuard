<?php
/**
 * Database schema and retention.
 *
 * @package PressGuard
 */

namespace PressGuard\Support;

defined( 'ABSPATH' ) || exit;

/**
 * Owns PressGuard's custom tables. Creating dedicated tables (instead of the
 * options table) keeps high-volume logs out of autoloaded options, and every
 * log table is capped + purged to avoid the DB bloat that plagues other
 * security plugins.
 */
final class Db {

	const SCHEMA_VERSION = 2;
	const SCHEMA_OPTION  = 'pressguard_schema_version';

	/**
	 * Fully-qualified name of the activity/event log table.
	 *
	 * @return string
	 */
	public static function events_table() {
		global $wpdb;
		return $wpdb->prefix . 'pressguard_events';
	}

	/**
	 * Summarize recorded security events during the last 24 hours.
	 *
	 * @return array|null Counts, or null if the log could not be read.
	 */
	public static function dashboard_event_counts() {
		global $wpdb;
		$events = self::events_table();
		$since  = wp_date( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery -- Internal table name, dashboard-only aggregate.
		$counts = $wpdb->get_row(
			$wpdb->prepare(
				"SELECT COUNT(CASE WHEN module = 'firewall' AND type = 'blocked' THEN 1 END) AS blocked,
				COUNT(CASE WHEN module = 'login' AND type IN ('login_failed', 'lockout', 'blocked_attempt') THEN 1 END) AS failed_logins,
				COUNT(CASE WHEN module <> 'traffic' AND severity >= %d THEN 1 END) AS warnings
				FROM {$events} WHERE created_at >= %s",
				Logger::SEVERITY_WARNING,
				$since
			),
			ARRAY_A
		);
		// phpcs:enable
		return is_array( $counts ) ? $counts : null;
	}

	/**
	 * Aggregate recorded requests, detections and crawler policies for two seven-day periods.
	 *
	 * @param string $since Inclusive start in the site's local time.
	 * @param string $until Exclusive end in the site's local time.
	 * @return array|null Daily counts and ranked breakdowns, or null on a query error.
	 */
	public static function traffic_report( $since, $until ) {
		global $wpdb;
		$events = self::events_table();
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery -- Internal table, bounded dashboard aggregates.
		$daily = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT DATE(created_at) AS day,
				COUNT(CASE WHEN module = 'traffic' THEN 1 END) AS visits,
				COUNT(CASE WHEN module = 'firewall' AND type = 'blocked' AND request_policy <> 'crawler' THEN 1 END) AS blocked,
				COUNT(CASE WHEN module = 'firewall' AND type = 'detected' THEN 1 END) AS detected,
				COUNT(CASE WHEN request_policy = 'crawler' THEN 1 END) AS crawler_blocks
				FROM {$events} WHERE created_at >= %s AND created_at < %s
				AND (module = 'traffic' OR (module = 'firewall' AND type IN ('blocked', 'detected')))
				GROUP BY DATE(created_at) ORDER BY day",
				$since,
				$until
			),
			ARRAY_A
		);
		if ( ! self::report_query_succeeded( $daily ) ) {
			return null;
		}
		$breakdown_since = ( new \DateTimeImmutable( $until, wp_timezone() ) )->modify( '-7 days' )->format( 'Y-m-d H:i:s' );
		$countries       = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT country_code AS label, COUNT(*) AS total FROM {$events}
				WHERE created_at >= %s AND created_at < %s AND module = 'traffic'
				GROUP BY country_code ORDER BY total DESC, label",
				$breakdown_since,
				$until
			),
			ARRAY_A
		);
		if ( ! self::report_query_succeeded( $countries ) ) {
			return null;
		}
		$crawlers = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT crawler AS label, COUNT(*) AS total,
				COUNT(CASE WHEN module = 'firewall' THEN 1 END) AS blocked
				FROM {$events} WHERE created_at >= %s AND created_at < %s AND crawler <> ''
				AND (module = 'traffic' OR (module = 'firewall' AND type = 'blocked'))
				GROUP BY crawler ORDER BY total DESC, label",
				$breakdown_since,
				$until
			),
			ARRAY_A
		);
		// phpcs:enable
		return self::report_query_succeeded( $crawlers ) ? compact( 'daily', 'countries', 'crawlers' ) : null;
	}

	/**
	 * Distinguish a failed report query from an empty set of matching rows.
	 *
	 * @param mixed $rows Query result.
	 * @return bool
	 */
	private static function report_query_succeeded( $rows ) {
		global $wpdb;
		return is_array( $rows ) && '' === $wpdb->last_error;
	}

	/**
	 * Create or upgrade tables via dbDelta. Safe to call repeatedly.
	 */
	public static function migrate() {
		global $wpdb;

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		$charset_collate = $wpdb->get_charset_collate();
		$events          = self::events_table();

		$sql = "CREATE TABLE {$events} (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			module VARCHAR(40) NOT NULL DEFAULT '',
			type VARCHAR(60) NOT NULL DEFAULT '',
			severity TINYINT UNSIGNED NOT NULL DEFAULT 2,
			user_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
			ip VARCHAR(45) NOT NULL DEFAULT '',
			message TEXT NULL,
			context LONGTEXT NULL,
			country_code CHAR(2) NOT NULL DEFAULT '',
			crawler VARCHAR(50) NOT NULL DEFAULT '',
			request_policy VARCHAR(16) NOT NULL DEFAULT '',
			PRIMARY KEY  (id),
			KEY created_at (created_at),
			KEY module_type (module, type),
			KEY ip (ip)
		) {$charset_collate};";

		dbDelta( $sql );

		update_option( self::SCHEMA_OPTION, self::SCHEMA_VERSION, false );
	}

	/**
	 * Run migrate() only when the stored schema version is behind.
	 */
	public static function maybe_migrate() {
		$current = (int) get_option( self::SCHEMA_OPTION, 0 );
		if ( $current < self::SCHEMA_VERSION ) {
			self::migrate();
		}
	}

	/**
	 * Purge events older than the retention window, then enforce a hard row cap.
	 *
	 * @param int $retention_days Days to keep.
	 * @param int $max_rows       Absolute row ceiling.
	 */
	public static function purge_events( $retention_days = 90, $max_rows = 100000 ) {
		global $wpdb;

		$events         = self::events_table();
		$retention_days = max( 1, (int) $retention_days );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name is internal.
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$events} WHERE created_at < ( NOW() - INTERVAL %d DAY )",
				$retention_days
			)
		);

		$count = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$events}" );
		if ( $count > $max_rows ) {
			$overflow = $count - $max_rows;
			$wpdb->query(
				$wpdb->prepare(
					"DELETE FROM {$events} ORDER BY id ASC LIMIT %d",
					$overflow
				)
			);
		}
		// phpcs:enable
	}

	/**
	 * Drop PressGuard tables. Called only from uninstall when the user opts in.
	 */
	public static function drop() {
		global $wpdb;
		$events = self::events_table();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$wpdb->query( "DROP TABLE IF EXISTS {$events}" );
		delete_option( self::SCHEMA_OPTION );
	}
}
