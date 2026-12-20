export const REQUESTS_PATH = "/requests";
export const requestPath = (id: string): string => `${REQUESTS_PATH}/${encodeURIComponent(id)}`;
export const WORKFLOWS_PATH = "/automation/workflows";
export const INBOX_PATH = "/approvals";
