// In-memory Bearer token store (never stored in localStorage/sessionStorage)
let memoryAuthToken: string | null = null;

export function setAuthToken(token: string | null): void {
  memoryAuthToken = token;
}

export function getAuthToken(): string | null {
  return memoryAuthToken;
}

export async function apiFetch<T>(url: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (memoryAuthToken) {
    headers.set('Authorization', `Bearer ${memoryAuthToken}`);
  }
  const response = await fetch(url, {
    ...options,
    headers,
  });

  const text = await response.text();
  let data: unknown = {};
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}: ${text.slice(0, 160)}`);
      }
      throw new Error('Server returned an unexpected non-JSON response.');
    }
  }

  if (!response.ok) {
    const errMsg =
      (data as { error?: string; detail?: string }).error ||
      (data as { detail?: string }).detail ||
      `HTTP ${response.status}`;
    throw new Error(errMsg);
  }
  return data as T;
}
