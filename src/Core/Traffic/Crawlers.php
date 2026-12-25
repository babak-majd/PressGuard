<?php
/**
 * User-Agent classification and crawler access settings.
 *
 * @package PressGuard
 */

namespace PressGuard\Core\Traffic;

use PressGuard\Support\Config;

defined( 'ABSPATH' ) || exit;

/** Shares the crawler token catalog between settings, logging and enforcement. */
final class Crawlers {
	const BLOCKED = 'traffic.crawlers.blocked';
	const CUSTOM  = 'traffic.crawlers.custom';

	/**
	 * Known request tokens, including automated crawlers and user-triggered fetchers.
	 *
	 * @return string[]
	 */
	public static function known() {
		return array( 'GPTBot', 'OAI-SearchBot', 'ChatGPT-User', 'ClaudeBot', 'Claude-SearchBot', 'Claude-User', 'CCBot', 'PerplexityBot', 'Perplexity-User', 'GoogleOther', 'Bytespider', 'Amazonbot', 'Meta-ExternalAgent', 'Meta-ExternalFetcher', 'cohere-ai', 'DuckAssistBot', 'MistralAI-User' );
	}

	/**
	 * Normalize literal, case-insensitive User-Agent tokens for configuration and reports.
	 *
	 * @param array $items Tokens from settings.
	 * @return string[]
	 */
	public static function tokens( array $items ) {
		$tokens = array();
		foreach ( $items as $item ) {
			if ( is_string( $item ) && preg_match( '/^[a-z0-9][a-z0-9_.-]{0,49}$/iD', trim( $item ) ) ) {
				$key            = strtolower( trim( $item ) );
				$tokens[ $key ] = $key;
			}
		}
		return array_values( array_slice( $tokens, 0, 50 ) );
	}

	/**
	 * Match complete tokens rather than substrings of other crawler names.
	 *
	 * @param string $ua    User-Agent header.
	 * @param array  $names Candidate tokens.
	 * @return string Matching normalized token or empty string.
	 */
	public static function match( $ua, array $names ) {
		if ( '' === $ua || empty( $names ) ) {
			return '';
		}
		$parts = preg_split( '/[^a-z0-9_.-]+/', strtolower( $ua ), -1, PREG_SPLIT_NO_EMPTY );
		foreach ( $names as $name ) {
			if ( in_array( $name, $parts, true ) ) {
				return $name;
			}
		}
		return '';
	}

	/**
	 * Identify known or administrator-specified crawler tokens.
	 *
	 * @param string $ua     User-Agent header.
	 * @param Config $config Plugin configuration.
	 * @return string
	 */
	public static function identify( $ua, Config $config ) {
		return self::match( $ua, array_merge( array_map( 'strtolower', self::known() ), self::tokens( (array) $config->get( self::CUSTOM, array() ) ) ) );
	}
}
