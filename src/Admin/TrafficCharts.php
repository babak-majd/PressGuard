<?php
/**
 * Dashboard traffic charts and their accessible data labels.
 *
 * @package PressGuard
 */

namespace PressGuard\Admin;

use PressGuard\Support\Config;
use PressGuard\Support\Db;

defined( 'ABSPATH' ) || exit;

/** Renders traffic analytics on the PressGuard dashboard. */
final class TrafficCharts {
	/**
	 * Display the last seven complete local days against the preceding seven.
	 *
	 * @param Config $config Plugin configuration.
	 */
	public static function render( Config $config ) {
		$today       = new \DateTimeImmutable( 'today', wp_timezone() );
		$start       = $today->modify( '-7 days' );
		$previous    = $start->modify( '-7 days' );
		$end         = $today->modify( '+1 day' );
		$chart_start = $end->modify( '-7 days' );
		$report      = Db::traffic_report( $previous->format( 'Y-m-d H:i:s' ), $end->format( 'Y-m-d H:i:s' ) );
		?>
		<h2><?php esc_html_e( 'Traffic and AI crawler analytics', 'pressguard' ); ?></h2>
		<?php
		if ( null === $report ) {
			echo '<p>' . esc_html__( 'Traffic analytics are unavailable.', 'pressguard' ) . '</p>';
			return;
		}

		$daily    = array_column( $report['daily'], null, 'day' );
		$visits   = array();
		$signals  = array();
		$baseline = 0;
		$total    = 0;
		for ( $date = $previous; $date < $end; $date = $date->modify( '+1 day' ) ) {
			$row   = $daily[ $date->format( 'Y-m-d' ) ] ?? array();
			$count = (int) ( $row['visits'] ?? 0 );
			if ( $date < $start ) {
				$baseline += $count;
				continue;
			}
			if ( $date < $today ) {
				$total += $count;
			}
			if ( $date < $chart_start ) {
				continue;
			}
			$label     = wp_date( get_option( 'date_format' ), $date->getTimestamp() );
			$visits[]  = array(
				'label'  => $label,
				'values' => array( $count ),
			);
			$signals[] = array(
				'label'  => $label,
				'values' => array( (int) ( $row['detected'] ?? 0 ), (int) ( $row['blocked'] ?? 0 ), (int) ( $row['crawler_blocks'] ?? 0 ) ),
			);
		}
		?>
		<p><?php esc_html_e( 'Charts show the last seven days, including today, in the site time zone. Growth compares the last seven complete days with the previous seven. CDN, cache and early firewall responses may not be counted.', 'pressguard' ); ?></p>
		<?php if ( ! $config->get( 'traffic.enabled', false ) ) : ?>
			<p><a href="<?php echo esc_url( admin_url( 'admin.php?page=pressguard-settings&tab=general' ) ); ?>"><?php esc_html_e( 'Enable Live Traffic to collect new visit data.', 'pressguard' ); ?></a></p>
		<?php endif; ?>
		<p>
			<?php
			printf(
				/* translators: 1: requests this period, 2: requests in the previous period. */
				esc_html__( 'Recorded visits: %1$s · Previous seven days: %2$s', 'pressguard' ),
				esc_html( number_format_i18n( $total ) ),
				esc_html( number_format_i18n( $baseline ) )
			);
			if ( $baseline > 0 && $config->get( 'traffic.enabled', false ) ) {
				$growth = 100 * ( $total - $baseline ) / $baseline;
				echo ' · ';
				/* translators: %s: signed percentage change without the percent sign. */
				printf( esc_html__( 'Change: %s%%', 'pressguard' ), esc_html( ( $growth > 0 ? '+' : '' ) . number_format_i18n( $growth, 1 ) ) );
			} else {
				echo ' · ' . esc_html__( 'Growth comparison unavailable.', 'pressguard' );
			}
			?>
		</p>
		<div class="pressguard-charts">
			<?php
			self::chart( __( 'Daily traffic', 'pressguard' ), $visits, array( __( 'Recorded visits', 'pressguard' ) ) );
			self::chart( __( 'Daily firewall activity', 'pressguard' ), $signals, array( __( 'Suspicious detections', 'pressguard' ), __( 'Other firewall blocks', 'pressguard' ), __( 'Crawler policy blocks', 'pressguard' ) ) );
			$countries = array();
			foreach ( array_slice( $report['countries'], 0, 10 ) as $row ) {
				$countries[] = array(
					'label'  => '' === $row['label'] ? __( 'Unknown country', 'pressguard' ) : $row['label'],
					'values' => array( (int) $row['total'] ),
				);
			}
			self::chart( __( 'Top countries (recorded visits)', 'pressguard' ), $countries, array( __( 'Recorded visits', 'pressguard' ) ) );
			$crawlers = array();
			foreach ( array_slice( $report['crawlers'], 0, 10 ) as $row ) {
				$crawlers[] = array(
					'label'  => $row['label'],
					'values' => array( (int) $row['total'] - (int) $row['blocked'], (int) $row['blocked'] ),
				);
			}
			self::chart( __( 'Top AI crawlers and fetchers', 'pressguard' ), $crawlers, array( __( 'Recorded visits', 'pressguard' ), __( 'Blocked requests', 'pressguard' ) ) );
			?>
		</div>
		<p><?php esc_html_e( 'Crawler names come from User-Agent headers and do not verify identity. Country and crawler breakdowns are collected only after this feature is installed.', 'pressguard' ); ?></p>
		<p><a class="button" href="<?php echo esc_url( admin_url( 'admin.php?page=pressguard-settings&tab=crawlers' ) ); ?>"><?php esc_html_e( 'Manage AI crawler access and country recording', 'pressguard' ); ?></a></p>
		<?php
	}

	/**
	 * Display a bar chart with text values and a caption, without a JS dependency.
	 *
	 * @param string $title Chart caption.
	 * @param array  $rows Row labels and counts.
	 * @param array  $series Count labels.
	 */
	private static function chart( $title, array $rows, array $series ) {
		$max = 0;
		foreach ( $rows as $row ) {
			$max = max( $max, max( $row['values'] ) );
		}
		?>
		<section class="pressguard-chart">
			<h3><?php echo esc_html( $title ); ?></h3>
			<?php if ( 0 === $max ) : ?>
				<p><?php esc_html_e( 'No data recorded for this period.', 'pressguard' ); ?></p>
			<?php else : ?>
				<table>
					<caption class="screen-reader-text"><?php echo esc_html( $title ); ?></caption>
					<tbody>
					<?php foreach ( $rows as $row ) : ?>
						<tr>
							<th scope="row"><?php echo esc_html( $row['label'] ); ?></th>
							<td>
								<?php foreach ( $row['values'] as $index => $value ) : ?>
									<div class="pressguard-chart__point">
										<span><?php echo esc_html( $series[ $index ] ); ?>: <strong><?php echo esc_html( number_format_i18n( $value ) ); ?></strong></span>
										<meter class="pressguard-chart__bar pressguard-chart__bar--<?php echo (int) $index; ?>" aria-hidden="true" min="0" max="<?php echo (int) $max; ?>" value="<?php echo (int) $value; ?>"></meter>
									</div>
								<?php endforeach; ?>
							</td>
						</tr>
					<?php endforeach; ?>
					</tbody>
				</table>
			<?php endif; ?>
		</section>
		<?php
	}
}
