<?php
/**
 * Admin UI: menu, dashboard, and chrome.
 *
 * @package PressGuard
 */

namespace PressGuard\Admin;

use PressGuard\Core\Scanner\Scanner;
use PressGuard\Core\Update\Updater;
use PressGuard\Module;
use PressGuard\Plugin;
use PressGuard\Support\Db;

defined( 'ABSPATH' ) || exit;

/**
 * Registers the top-level PressGuard admin menu and renders a native-looking
 * WordPress dashboard. Submenus for each feature area are added as their
 * modules land; for now the dashboard gives an at-a-glance status.
 */
final class Admin implements Module {

	const MENU_SLUG  = 'pressguard';
	const CAPABILITY = 'manage_options';
	const COFFEE_URL = 'https://bobclub.ir/coffee';

	/**
	 * Plugin container.
	 *
	 * @var Plugin
	 */
	private $plugin;

	/**
	 * Constructor.
	 *
	 * @param Plugin $plugin Container.
	 */
	public function __construct( Plugin $plugin ) {
		$this->plugin = $plugin;
	}

	/**
	 * {@inheritDoc}
	 */
	public function id() {
		return 'admin';
	}

	/**
	 * {@inheritDoc}
	 */
	public function register() {
		if ( ! is_admin() ) {
			return;
		}

		( new Settings( $this->plugin ) )->register();
		( new Expert( $this->plugin ) )->register();
		( new ImportExport( $this->plugin ) )->register();
		( new Wizard( $this->plugin ) )->register();

		add_action( 'admin_menu', array( $this, 'register_menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_filter( 'admin_footer_text', array( $this, 'footer_text' ) );
		add_filter(
			'plugin_action_links_' . PRESSGUARD_BASENAME,
			array( $this, 'action_links' )
		);
	}

	/**
	 * Register the top-level menu and the Dashboard subpage.
	 */
	public function register_menu() {
		$hook = add_menu_page(
			__( 'PressGuard', 'pressguard' ),
			__( 'PressGuard', 'pressguard' ),
			self::CAPABILITY,
			self::MENU_SLUG,
			array( $this, 'render_dashboard' ),
			'dashicons-shield',
			81
		);

		add_submenu_page(
			self::MENU_SLUG,
			__( 'Dashboard', 'pressguard' ),
			__( 'Dashboard', 'pressguard' ),
			self::CAPABILITY,
			self::MENU_SLUG,
			array( $this, 'render_dashboard' )
		);

		add_submenu_page(
			self::MENU_SLUG,
			__( 'Activity Log', 'pressguard' ),
			__( 'Activity Log', 'pressguard' ),
			self::CAPABILITY,
			self::MENU_SLUG . '-activity',
			array( $this, 'render_activity' )
		);

		/**
		 * Let feature modules add their own submenus under PressGuard.
		 *
		 * @param string $parent_slug The PressGuard menu slug.
		 * @param string $capability  Capability required to view pages.
		 */
		do_action( 'pressguard_admin_menu', self::MENU_SLUG, self::CAPABILITY );

		unset( $hook );
	}

	/**
	 * Enqueue admin styles on PressGuard screens only.
	 *
	 * @param string $hook_suffix Current admin page hook.
	 */
	public function enqueue_assets( $hook_suffix ) {
		if ( false === strpos( (string) $hook_suffix, self::MENU_SLUG ) ) {
			return;
		}

		wp_enqueue_style(
			'pressguard-admin',
			PRESSGUARD_URL . 'assets/admin.css',
			array(),
			PRESSGUARD_VERSION
		);
	}

	/**
	 * Render the dashboard using native WP admin markup.
	 */
	public function render_dashboard() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			return;
		}

		$config   = $this->plugin->config();
		$firewall = $config->get( 'firewall.mode', 'learning' );
		$enabled  = $config->is_enabled( 'firewall' );

		$cards = array(
			array(
				'label' => __( 'Firewall', 'pressguard' ),
				'value' => $enabled ? $this->firewall_mode_label( $firewall ) : __( 'Off', 'pressguard' ),
				'state' => $enabled && 'enabled' === $firewall ? 'ok' : 'warn',
			),
			array(
				'label' => __( 'Login protection', 'pressguard' ),
				'value' => $config->is_enabled( 'login' ) ? __( 'On', 'pressguard' ) : __( 'Off', 'pressguard' ),
				'state' => $config->is_enabled( 'login' ) ? 'ok' : 'warn',
			),
			array(
				'label' => __( 'Hardening', 'pressguard' ),
				'value' => $config->is_enabled( 'hardening' ) ? __( 'On', 'pressguard' ) : __( 'Off', 'pressguard' ),
				'state' => $config->is_enabled( 'hardening' ) ? 'ok' : 'warn',
			),
			array(
				'label' => __( 'Extended WAF', 'pressguard' ),
				'value' => \PressGuard\Core\Firewall\Extended::is_active() ? __( 'Active (pre-WordPress)', 'pressguard' ) : __( 'Not installed', 'pressguard' ),
				'state' => \PressGuard\Core\Firewall\Extended::is_active() ? 'ok' : 'warn',
			),
		);
		?>
		<div class="wrap pressguard-wrap">
			<h1><?php esc_html_e( 'PressGuard', 'pressguard' ); ?></h1>
			<p class="description">
				<?php esc_html_e( 'Complete, free WordPress security. More modules arrive as you enable them.', 'pressguard' ); ?>
			</p>

			<div class="pressguard-cards">
				<?php foreach ( $cards as $card ) : ?>
					<div class="pressguard-card pressguard-card--<?php echo esc_attr( $card['state'] ); ?>">
						<span class="pressguard-card__label"><?php echo esc_html( $card['label'] ); ?></span>
						<span class="pressguard-card__value"><?php echo esc_html( $card['value'] ); ?></span>
					</div>
				<?php endforeach; ?>
			</div>

			<?php $this->render_security_summary(); ?>
			<?php TrafficCharts::render( $config ); ?>

			<?php if ( current_user_can( 'update_plugins' ) && $this->plugin->module( 'updater' ) instanceof Updater ) : ?>
				<h2><?php esc_html_e( 'Plugin updates', 'pressguard' ); ?></h2>
				<p>
					<?php /* translators: %s: installed plugin version. */ ?>
					<?php printf( esc_html__( 'Installed version: %s', 'pressguard' ), esc_html( PRESSGUARD_VERSION ) ); ?>
					<a class="button" href="<?php echo esc_url( Updater::check_url() ); ?>"><?php esc_html_e( 'Check for updates', 'pressguard' ); ?></a>
				</p>
			<?php endif; ?>

			<div class="pressguard-coffee notice notice-info is-dismissible">
				<p>
					<?php esc_html_e( 'If PressGuard saves you time:', 'pressguard' ); ?>
					<a href="<?php echo esc_url( self::COFFEE_URL ); ?>" target="_blank" rel="noopener noreferrer">
						<?php esc_html_e( 'buy me a coffee', 'pressguard' ); ?> &#9749;
					</a>
				</p>
			</div>
		</div>
		<?php
	}

	/** Render the activity totals and the latest scanner state. */
	private function render_security_summary() {
		$counts  = Db::dashboard_event_counts();
		$labels  = array(
			'blocked'       => __( 'Firewall blocks', 'pressguard' ),
			'failed_logins' => __( 'Failed login events', 'pressguard' ),
			'warnings'      => __( 'Security warnings and errors', 'pressguard' ),
		);
		$scanner = $this->plugin->module( 'scanner' );
		?>
		<h2><?php esc_html_e( 'Security activity in the last 24 hours', 'pressguard' ); ?></h2>
		<?php if ( null === $counts ) : ?>
			<p><?php esc_html_e( 'Activity statistics are unavailable.', 'pressguard' ); ?></p>
		<?php else : ?>
			<div class="pressguard-cards">
				<?php foreach ( $labels as $key => $label ) : ?>
					<div class="pressguard-card">
						<span class="pressguard-card__label"><?php echo esc_html( $label ); ?></span>
						<span class="pressguard-card__value"><?php echo esc_html( number_format_i18n( (int) $counts[ $key ] ) ); ?></span>
					</div>
				<?php endforeach; ?>
			</div>
		<?php endif; ?>
		<p><a href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-activity' ) ); ?>"><?php esc_html_e( 'View activity log', 'pressguard' ); ?></a></p>
		<?php if ( $scanner instanceof Scanner ) : ?>
			<?php
			$state   = $scanner->get_state();
			$updated = (int) ( $state['updated'] ?? 0 );
			$states  = array(
				'running' => __( 'Scanning…', 'pressguard' ),
				'done'    => __( 'Scan complete.', 'pressguard' ),
				'error'   => __( 'The scan stopped with an error.', 'pressguard' ),
			);
			?>
			<h2><?php esc_html_e( 'Latest scan', 'pressguard' ); ?></h2>
			<p>
				<?php echo esc_html( $states[ $state['status'] ?? '' ] ?? __( 'No scan has been run yet.', 'pressguard' ) ); ?>
				<?php if ( $updated ) : ?>
					&middot; <?php echo esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $updated ) ); ?>
				<?php endif; ?>
			</p>
			<?php if ( isset( $state['scanned'], $state['findings_count'] ) ) : ?>
				<p>
					<?php /* translators: 1: formatted number of files scanned, 2: formatted number of findings. */ ?>
					<?php printf( esc_html__( 'Files scanned: %1$s · Findings: %2$s', 'pressguard' ), esc_html( number_format_i18n( (int) $state['scanned'] ) ), esc_html( number_format_i18n( (int) $state['findings_count'] ) ) ); ?>
				</p>
			<?php endif; ?>
			<p><a href="<?php echo esc_url( admin_url( 'admin.php?page=' . Scanner::ADMIN_SLUG ) ); ?>"><?php esc_html_e( 'Open scanner', 'pressguard' ); ?></a></p>
		<?php endif; ?>
		<?php
	}

	/**
	 * Render the Activity Log screen.
	 */
	public function render_activity() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			return;
		}

		$table = new EventsTable();
		$table->prepare_items();
		?>
		<div class="wrap pressguard-wrap">
			<h1><?php esc_html_e( 'Activity Log', 'pressguard' ); ?></h1>
			<p class="description">
				<?php esc_html_e( 'Security events and user activity. Older rows are purged automatically to keep the database lean.', 'pressguard' ); ?>
			</p>
			<form method="get">
				<input type="hidden" name="page" value="<?php echo esc_attr( self::MENU_SLUG . '-activity' ); ?>" />
				<?php
				$table->search_box( __( 'Search', 'pressguard' ), 'pressguard-events' );
				$table->display();
				?>
			</form>
		</div>
		<?php
	}

	/**
	 * Human-readable firewall mode label.
	 *
	 * @param string $mode Stored mode.
	 * @return string
	 */
	private function firewall_mode_label( $mode ) {
		switch ( $mode ) {
			case 'enabled':
				return __( 'Enabled', 'pressguard' );
			case 'detect':
				return __( 'Detection only', 'pressguard' );
			default:
				return __( 'Learning', 'pressguard' );
		}
	}

	/**
	 * Add a coffee link to the admin footer on PressGuard screens.
	 *
	 * @param string $text Existing footer text.
	 * @return string
	 */
	public function footer_text( $text ) {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( $screen && false !== strpos( (string) $screen->id, self::MENU_SLUG ) ) {
			// Single line, PressPilot-style: name + version · coffee.
			return sprintf(
				'<span style="opacity:.85;">PressGuard <code style="background:transparent;">v%1$s</code> &middot; %2$s &middot; %3$s</span>',
				esc_html( PRESSGUARD_VERSION ),
				'<a href="' . esc_url( self::COFFEE_URL ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Buy me a coffee', 'pressguard' ) . ' &#9749;</a>',
				'<a href="https://github.com/babak-majd/PressGuard" target="_blank" rel="noopener noreferrer">GitHub</a>'
			);
		}

		return $text;
	}

	/**
	 * Add a Dashboard shortcut to the plugins list row.
	 *
	 * @param array $links Existing action links.
	 * @return array
	 */
	public function action_links( $links ) {
		$url      = admin_url( 'admin.php?page=' . self::MENU_SLUG );
		$shortcut = '<a href="' . esc_url( $url ) . '">' . esc_html__( 'Dashboard', 'pressguard' ) . '</a>';
		array_unshift( $links, $shortcut );

		return $links;
	}
}
