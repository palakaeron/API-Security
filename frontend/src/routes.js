const id = "(\\d+)";

export function parseRoute(pathname) {
  if (pathname === "/" || pathname === "/dashboard") return { name: "dashboard" };
  if (pathname === "/login") return { name: "login" };
  if (pathname === "/apis") return { name: "apis" };
  if (pathname === "/scans") return { name: "scans" };

  let match = pathname.match(new RegExp(`^/apis/${id}/discovery$`));
  if (match) return { name: "discovery", apiId: Number(match[1]) };

  match = pathname.match(new RegExp(`^/apis/${id}/scans/new$`));
  if (match) return { name: "newScan", apiId: Number(match[1]) };

  match = pathname.match(new RegExp(`^/apis/${id}/scans$`));
  if (match) return { name: "apiScans", apiId: Number(match[1]) };

  match = pathname.match(new RegExp(`^/apis/${id}$`));
  if (match) return { name: "api", apiId: Number(match[1]) };

  match = pathname.match(new RegExp(`^/scans/${id}$`));
  if (match) return { name: "scan", scanId: Number(match[1]) };

  match = pathname.match(new RegExp(`^/findings/${id}$`));
  if (match) return { name: "finding", findingId: Number(match[1]) };

  return { name: "dashboard" };
}

export function resolveRoute(pathname, authenticated) {
  const route = parseRoute(pathname);
  if (!authenticated) {
    return {
      name: "login",
      returnTo: route.name === "login" ? "/dashboard" : pathname,
    };
  }
  return route.name === "login" ? { name: "dashboard" } : route;
}
