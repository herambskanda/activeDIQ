export const REQUESTS_PATH = "/requests";
export const requestPath = (id: string): string => `${REQUESTS_PATH}/${encodeURIComponent(id)}`;
