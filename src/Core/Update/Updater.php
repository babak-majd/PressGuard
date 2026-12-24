<?php
/**
 * Self-update from GitHub releases.
 *
 * @package PressGuard
 */

namespace PressGuard\Core\Update;

use PressGuard\Module;
use PressGuard\Plugin;

defined( 'ABSPATH' ) || exit;

/**
 * Lets PressGuard update itself from GitHub releases (it isn't hosted on
 * WordPress.org). It checks the latest release, and when the tag is newer than
 * the installed version it feeds WordPress's normal plugin-update flow — so the
 * admin sees an update on the Plugins screen and can one-click upgrade. The
 * downloaded zipball's folder is renamed back to `pressguard` on install.
 */
final class Updater implements Module {

	const REPO         = 'babak-majd/PressGuard';
	const CACHE_KEY    = 'pressguard_update_check';
	const CACHE_TTL    = 43200; // 12h.
	const CHECK_ACTION = 'pressguard_check_update';

	/**
	 * Constructor. Accepts the container to satisfy the module contract; the
	 * updater itself works from the PRESSGUARD_* constants and GitHub.
	 *
	 * @param Plugin $plugin Container (unused).
	 */
	public function __construct( Plugin $plugin ) {
		unset( $plugin );
	}

	/**
	 * {@inheritDoc}
	 */
	public function id() {
		return 'updater';
	}

	/**
	 * {@inheritDoc}
	 */
	public function register() {
		add_filter( 'update_plugins_github.com', array( $this, 'github_update' ), 10, 3 );
		// Also support WordPress 5.6–5.7 and checks that exit early when WordPress.org is unavailable.
		add_filter( 'pre_set_site_transient_update_plugins', array( $this, 'inject_update' ) );
		add_filter( 'plugins_api', array( $this, 'plugin_info' ), 10, 3 );
		add_filter( 'upgrader_source_selection', array( $this, 'fix_source_dir' ), 10, 4 );
		add_action( 'pressguard_force_update_check', array( $this, 'flush' ) );
		add_action( 'admin_post_' . self::CHECK_ACTION, array( $this, 'check_now' ) );
		add_action( 'admin_notices', array( $this, 'check_notice' ) );
		add_action( 'network_admin_notices', array( $this, 'check_notice' ) );
		add_filter( 'plugin_action_links_' . PRESSGUARD_BASENAME, array( $this, 'action_links' ) );
		add_filter( 'network_admin_plugin_action_links_' . PRESSGUARD_BASENAME, array( $this, 'action_links' ) );
	}

	/**
	 * Clear the cached remote check.
	 */
	public function flush() {
		delete_site_transient( self::CACHE_KEY );
		delete_transient( self::CACHE_KEY ); // Clear the pre-network cache on upgrades.
	}

	/**
	 * Fetch the latest release from GitHub (cached).
	 *
	 * @return array|null { version, package, url, body, published }
	 */
	private function latest_release() {
		$cached = get_site_transient( self::CACHE_KEY );
		if ( is_array( $cached ) ) {
			return empty( $cached ) ? null : $cached;
		}

		$res = wp_remote_get(
			'https://api.github.com/repos/' . self::REPO . '/releases/latest',
			array(
				'timeout' => 15,
				'headers' => array(
					'Accept'     => 'application/vnd.github+json',
					'User-Agent' => 'PressGuard',
				),
			)
		);
		if ( is_wp_error( $res ) || 200 !== (int) wp_remote_retrieve_response_code( $res ) ) {
			set_site_transient( self::CACHE_KEY, array(), 5 * MINUTE_IN_SECONDS );
			return null;
		}

		$body = json_decode( wp_remote_retrieve_body( $res ), true );
		if ( ! is_array( $body ) || ! is_string( $body['tag_name'] ?? null ) || ! preg_match( '/^v?(\d+\.\d+\.\d+)$/D', $body['tag_name'], $tag ) ) {
			set_site_transient( self::CACHE_KEY, array(), 5 * MINUTE_IN_SECONDS );
			return null;
		}

		// Prefer an attached .zip asset; otherwise fall back to the zipball.
		$package    = isset( $body['zipball_url'] ) ? $body['zipball_url'] : '';
		$asset_name = 'pressguard-' . $tag[1] . '.zip';
		foreach ( (array) ( $body['assets'] ?? array() ) as $asset ) {
			if ( isset( $asset['name'], $asset['browser_download_url'] ) && $asset['name'] === $asset_name ) {
				$package = $asset['browser_download_url'];
				break;
			}
		}

		$data = array(
			'version'   => $tag[1],
			'package'   => $package,
			'url'       => isset( $body['html_url'] ) ? $body['html_url'] : '',
			'body'      => isset( $body['body'] ) ? (string) $body['body'] : '',
			'published' => isset( $body['published_at'] ) ? $body['published_at'] : '',
		);
		set_site_transient( self::CACHE_KEY, $data, self::CACHE_TTL );
		return $data;
	}

	/**
	 * Supply update metadata to WordPress 5.8+ for this plugin only.
	 *
	 * @param array|false $update Existing response.
	 * @param array       $headers Plugin headers.
	 * @param string      $file Plugin basename.
	 * @return array|false
	 */
	public function github_update( $update, $headers, $file ) {
		if ( PRESSGUARD_BASENAME !== $file || 'https://github.com/' . self::REPO !== ( $headers['UpdateURI'] ?? '' ) ) {
			return $update;
		}
		return $this->update_item( $this->latest_release() ) ?? $update;
	}

	/**
	 * Convert a GitHub release to WordPress plugin update metadata.
	 *
	 * @param array|null $release GitHub release.
	 * @return array|null
	 */
	private function update_item( $release ) {
		if ( empty( $release['package'] ) ) {
			return null;
		}
		return array(
			'id'           => 'https://github.com/' . self::REPO,
			'slug'         => 'pressguard',
			'plugin'       => PRESSGUARD_BASENAME,
			'version'      => $release['version'],
			'new_version'  => $release['version'],
			'url'          => $release['url'],
			'package'      => $release['package'],
			'requires'     => PRESSGUARD_MIN_WP,
			'requires_php' => PRESSGUARD_MIN_PHP,
		);
	}

	/**
	 * Inject an available update into the plugins update transient.
	 *
	 * @param mixed $transient Update transient.
	 * @return mixed
	 */
	public function inject_update( $transient ) {
		if ( ! is_object( $transient ) ) {
			return $transient;
		}
		$item = $this->update_item( $this->latest_release() );
		if ( ! $item ) {
			return $transient;
		}

		unset( $transient->response[ PRESSGUARD_BASENAME ], $transient->no_update[ PRESSGUARD_BASENAME ] );
		if ( version_compare( $item['version'], PRESSGUARD_VERSION, '>' ) ) {
			$transient->response[ PRESSGUARD_BASENAME ] = (object) $item;
		} else {
			$transient->no_update[ PRESSGUARD_BASENAME ] = (object) $item;
		}
		return $transient;
	}

	/**
	 * Add a manual check to the plugin row.
	 *
	 * @param array $links Plugin action links.
	 * @return array
	 */
	public function action_links( $links ) {
		if ( current_user_can( 'update_plugins' ) ) {
			$links[] = '<a href="' . esc_url( self::check_url() ) . '">' . esc_html__( 'Check for updates', 'pressguard' ) . '</a>';
		}
		return $links;
	}

	/**
	 * Build the nonce-protected URL for a manual check.
	 *
	 * @return string
	 */
	public static function check_url() {
		return wp_nonce_url( admin_url( 'admin-post.php?action=' . self::CHECK_ACTION ), self::CHECK_ACTION );
	}

	/** Refresh GitHub independently of WordPress.org and publish its result to WordPress. */
	public function check_now() {
		if ( ! current_user_can( 'update_plugins' ) ) {
			wp_die( esc_html__( 'Not allowed.', 'pressguard' ) );
		}
		check_admin_referer( self::CHECK_ACTION );
		$this->flush();
		$release = $this->latest_release();
		$status  = 'error';
		if ( ! empty( $release['package'] ) ) {
			$current = get_site_transient( 'update_plugins' );
			set_site_transient( 'update_plugins', $this->inject_update( is_object( $current ) ? $current : new \stdClass() ) );
			$status = version_compare( $release['version'], PRESSGUARD_VERSION, '>' ) ? 'available' : 'current';
		}

		wp_safe_redirect( add_query_arg( 'pressguard_update', $status, network_admin_url( 'plugins.php' ) ) );
		exit;
	}

	/** Show whether the manual check found an update or could not check GitHub. */
	public function check_notice() {
		$screen = get_current_screen();
		if ( ! $screen || ! in_array( $screen->base, array( 'plugins', 'plugins-network' ), true ) || ! current_user_can( 'update_plugins' ) ) {
			return;
		}
		$status   = isset( $_GET['pressguard_update'] ) ? sanitize_key( wp_unslash( $_GET['pressguard_update'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
		$messages = array(
			'available' => __( 'PressGuard: A GitHub update is available in the plugin list.', 'pressguard' ),
			'current'   => __( 'PressGuard is up to date.', 'pressguard' ),
			'error'     => __( 'PressGuard could not retrieve an update package from GitHub. Try again later.', 'pressguard' ),
		);
		if ( isset( $messages[ $status ] ) ) {
			printf( '<div class="notice notice-%s is-dismissible"><p>%s</p></div>', 'error' === $status ? 'warning' : 'success', esc_html( $messages[ $status ] ) );
		}
	}

	/**
	 * Provide the "View details" payload.
	 *
	 * @param false|object|array $result Default result.
	 * @param string             $action API action.
	 * @param object             $args   Request args.
	 * @return false|object
	 */
	public function plugin_info( $result, $action, $args ) {
		if ( 'plugin_information' !== $action || empty( $args->slug ) || 'pressguard' !== $args->slug ) {
			return $result;
		}
		$release = $this->latest_release();
		if ( ! $release ) {
			return $result;
		}

		return (object) array(
			'name'          => 'PressGuard',
			'slug'          => 'pressguard',
			'version'       => $release['version'],
			'author'        => '<a href="https://bobclub.ir">Babak Majd</a>',
			'homepage'      => 'https://github.com/' . self::REPO,
			'download_link' => $release['package'],
			'sections'      => array(
				'changelog' => wpautop( esc_html( $release['body'] ) ),
			),
			'icons'         => array(
				'svg'     => PRESSGUARD_URL . 'assets/icon.svg',
				'default' => PRESSGUARD_URL . 'assets/icon.svg',
			),
		);
	}

	/**
	 * Rename the extracted GitHub zip folder back to `pressguard`.
	 *
	 * @param string $source        Extracted source dir.
	 * @param string $remote_source Remote source dir.
	 * @param object $upgrader       Upgrader instance.
	 * @param array  $args          Hook args.
	 * @return string|\WP_Error
	 */
	public function fix_source_dir( $source, $remote_source, $upgrader, $args = array() ) {
		if ( empty( $args['plugin'] ) || PRESSGUARD_BASENAME !== $args['plugin'] ) {
			return $source;
		}
		global $wp_filesystem;
		$folder = dirname( PRESSGUARD_BASENAME );
		if ( '.' === $folder ) {
			return $source;
		}
		$desired = trailingslashit( $remote_source ) . $folder;
		if ( untrailingslashit( $source ) === $desired ) {
			return $source;
		}
		if ( $wp_filesystem && $wp_filesystem->move( $source, $desired ) ) {
			return trailingslashit( $desired );
		}
		return new \WP_Error( 'pressguard_update_directory', __( 'The PressGuard update could not be placed in the installed plugin directory.', 'pressguard' ) );
	}
}
