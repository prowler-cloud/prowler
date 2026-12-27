// Loopback redirect hosts (RFC 8252 section 7.3): any local app can listen there,
// so the client's identity cannot be verified. Takes a host with an optional port.
export const isLoopbackHost = (host: string) => {
  // The URL parser drops the port and any userinfo, and normalizes IPv4 forms
  const url = `http://${host}`;
  if (!URL.canParse(url)) return false;
  const { hostname } = new URL(url);
  return (
    hostname === "localhost" ||
    hostname === "[::1]" ||
    /^127(\.\d+){3}$/.test(hostname)
  );
};
