import { connect } from "node:tls";

/**
 * Checks whether a TLS handshake with the host completes, certificate errors ignored.
 * Tests against badssl.com skip themselves when the service is unreachable or resets
 * connections, so an outage there does not fail the suite.
 */
export function canHandshake(host: string, timeout = 5000): Promise<boolean> {
	return new Promise((resolve) => {
		const socket = connect(
			{ host, port: 443, servername: host, rejectUnauthorized: false, timeout },
			() => {
				socket.end();
				resolve(true);
			},
		);
		socket.on("error", () => resolve(false));
		socket.on("timeout", () => {
			socket.destroy();
			resolve(false);
		});
	});
}

/** Returns a map of host → reachable and warns about every unreachable host. */
export async function reachableHosts(
	...hosts: string[]
): Promise<Record<string, boolean>> {
	const results = await Promise.all(hosts.map((host) => canHandshake(host)));
	const reachable: Record<string, boolean> = {};
	hosts.forEach((host, i) => {
		reachable[host] = results[i] ?? false;
		if (!reachable[host]) {
			console.warn(`${host} is unreachable, skipping tests that depend on it`);
		}
	});
	return reachable;
}

/** badssl.com resets connections now and then, retry before failing. */
export const networkRetry = { retry: 2 };
