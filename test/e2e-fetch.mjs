// Preloaded into the action under test: sends OSV calls to the local fake
// and refuses any other request that would leave the machine.
const realFetch = globalThis.fetch;
const fake = process.env.FAKE_SERVICES_URL;

globalThis.fetch = (input, init) => {
  const url = String(input instanceof Request ? input.url : input);
  if (url.startsWith('https://api.osv.dev/')) {
    return realFetch(url.replace('https://api.osv.dev', `${fake}/osv`), init);
  }
  if (url.startsWith(fake)) return realFetch(input, init);
  return Promise.reject(new Error(`e2e: blocked network request to ${url}`));
};
