// The one way out to the network: an https GET that follows no redirect and reads a bounded body.

export type Fetch = typeof fetch;
export type Reply = { status: number; body: string };

const FETCH_TIMEOUT = 30_000;

// Collects a byte stream, aborting as soon as the cap is exceeded.
export async function readCapped(chunks: AsyncIterable<Uint8Array>, maxBytes: number): Promise<string> {
    const parts: Uint8Array[] = [];
    let total = 0;
    for await (const chunk of chunks) {
        total += chunk.byteLength;
        if (total > maxBytes) {
            throw new Error(`body exceeds the ${maxBytes} byte limit`);
        }
        parts.push(chunk);
    }
    return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(parts));
}

export async function get(url: string, maxBytes: number, fetcher: Fetch = fetch): Promise<Reply> {
    // A redirect could leave the approved host: refuse it.
    const response = await fetcher(url, {
        redirect: 'error',
        headers: { accept: 'application/json' },
        signal: AbortSignal.timeout(FETCH_TIMEOUT),
    });
    if (response.body === null) {
        return { status: response.status, body: '' };
    }
    if (Number(response.headers.get('content-length') ?? '0') > maxBytes) {
        await response.body.cancel();
        throw new Error(`body exceeds the ${maxBytes} byte limit`);
    }
    return { status: response.status, body: await readCapped(response.body as unknown as AsyncIterable<Uint8Array>, maxBytes) };
}
