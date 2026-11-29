export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

function failureMessage(response, payload) {
  const detail = payload?.detail;
  return typeof detail === "string" && detail.trim()
    ? detail
    : `Request failed (${response.status})`;
}

export function createApiClient({ baseUrl, getToken, fetchImpl = globalThis.fetch }) {
  async function request(path, options = {}, responseType = "json") {
    const headers = { Accept: "application/json", ...options.headers };
    const token = getToken();
    if (token) headers.Authorization = `Bearer ${token}`;
    if (options.body !== undefined) headers["Content-Type"] = "application/json";

    const response = await fetchImpl(`${baseUrl}${path}`, {
      ...options,
      headers,
    });

    if (!response.ok) {
      let payload;
      try {
        payload = await response.json();
      } catch {
        payload = null;
      }
      throw new ApiError(response.status, failureMessage(response, payload));
    }

    if (response.status === 204) return null;
    return responseType === "blob" ? response.blob() : response.json();
  }

  return {
    request,
    getJson: (path) => request(path),
    getBlob: (path) => request(path, {}, "blob"),
    postJson: (path, body) => request(path, { method: "POST", body: JSON.stringify(body) }),
    patchJson: (path, body) => request(path, { method: "PATCH", body: JSON.stringify(body) }),
  };
}
