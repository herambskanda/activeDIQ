export const DIRECTORIES_PATH = "/settings/directories";

export const directoryPath = (id: string): string =>
  `${DIRECTORIES_PATH}/${encodeURIComponent(id)}`;
