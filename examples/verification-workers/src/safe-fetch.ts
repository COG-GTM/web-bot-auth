// Copyright 2025 Cloudflare, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

export const DIRECTORY_FETCH_TIMEOUT_MS = 5_000;
export const DIRECTORY_RESPONSE_MAX_BYTES = 64_000;

const BLOCKED_HOSTNAMES = new Set([
	"localhost",
	"metadata.google.internal",
	"metadata.goog",
]);

const BLOCKED_HOSTNAME_SUFFIXES = [".localhost", ".local", ".internal"];

function isBlockedIPv4(hostname: string): boolean {
	const octets = hostname.split(".");
	if (octets.length !== 4) {
		return false;
	}
	const parsed: number[] = [];
	for (const octet of octets) {
		if (!/^\d{1,3}$/.test(octet)) {
			return false;
		}
		const value = Number(octet);
		if (value > 255) {
			return false;
		}
		parsed.push(value);
	}

	const [a, b] = parsed as [number, number, number, number];
	return (
		a === 0 || // "this" network
		a === 10 || // private
		a === 127 || // loopback
		(a === 100 && b >= 64 && b <= 127) || // carrier-grade NAT
		(a === 169 && b === 254) || // link-local, cloud metadata
		(a === 172 && b >= 16 && b <= 31) || // private
		(a === 192 && b === 0) || // IETF protocol assignments
		(a === 192 && b === 168) || // private
		(a === 198 && (b === 18 || b === 19)) || // benchmarking
		a >= 224 // multicast and reserved
	);
}

function isBlockedIPv6(hostname: string): boolean {
	if (!hostname.startsWith("[") || !hostname.endsWith("]")) {
		return false;
	}
	const address = hostname.slice(1, -1).toLowerCase();
	const mapped = address.match(/^(?:::ffff:)(\d{1,3}(?:\.\d{1,3}){3})$/);
	if (mapped !== null) {
		return isBlockedIPv4(mapped[1]);
	}
	return (
		address === "::" ||
		address === "::1" ||
		address.startsWith("fc") || // unique local
		address.startsWith("fd") || // unique local
		address.startsWith("fe8") || // link-local
		address.startsWith("fe9") ||
		address.startsWith("fea") ||
		address.startsWith("feb") ||
		address.startsWith("ff") // multicast
	);
}

/**
 * Validates a URL the worker is about to fetch on behalf of a remote client.
 *
 * Returns the parsed URL, or an error message describing why the destination
 * is not allowed. Note that hostnames resolving to internal addresses cannot
 * be detected here, only address literals are rejected.
 */
export function validatePublicHTTPSURL(
	url: string,
	label = "URL"
): URL | string {
	let parsed: URL;
	try {
		parsed = new URL(url);
	} catch {
		return `${label} must be valid`;
	}

	if (parsed.protocol !== "https:") {
		return `${label} must use "https:"`;
	}
	if (parsed.username !== "" || parsed.password !== "") {
		return `${label} must not include credentials`;
	}
	if (parsed.port !== "") {
		return `${label} must not use a custom port`;
	}

	const hostname = parsed.hostname.toLowerCase();
	if (
		BLOCKED_HOSTNAMES.has(hostname) ||
		BLOCKED_HOSTNAME_SUFFIXES.some((suffix) => hostname.endsWith(suffix)) ||
		isBlockedIPv4(hostname) ||
		isBlockedIPv6(hostname)
	) {
		return `${label} must not target a private or reserved address`;
	}

	return parsed;
}

export async function readTextWithLimit(
	response: Response,
	byteLimit: number
): Promise<string> {
	if (response.body === null) {
		return "";
	}

	const reader = response.body.getReader();
	const decoder = new TextDecoder();
	let bytesRead = 0;
	let text = "";

	while (true) {
		const result = await reader.read();
		if (result.done) {
			return text + decoder.decode();
		}

		bytesRead += result.value.byteLength;
		if (bytesRead > byteLimit) {
			await reader.cancel();
			throw new Error("Directory response is too large");
		}
		text += decoder.decode(result.value, { stream: true });
	}
}

/**
 * Fetches JSON from a client-supplied URL without following redirects, with a
 * fetch timeout and a bounded response size.
 */
export async function fetchPublicJSON(url: string): Promise<unknown> {
	const parsed = validatePublicHTTPSURL(url);
	if (typeof parsed === "string") {
		throw new Error(parsed);
	}

	const response = await fetch(parsed.toString(), {
		redirect: "manual",
		signal: AbortSignal.timeout(DIRECTORY_FETCH_TIMEOUT_MS),
	});
	if (!response.ok) {
		throw new Error(`failed to fetch ${parsed.toString()}: ${response.status}`);
	}

	return JSON.parse(
		await readTextWithLimit(response, DIRECTORY_RESPONSE_MAX_BYTES)
	);
}
