import { defineCatalogue, translator } from "../../app/i18n";

export const catalogue = defineCatalogue("migration", {
  navImport: "ADManager Plus import",
  title: "ADManager Plus import",
  sub: "See what carries over from an ADManager Plus user export. Nothing in your directory is changed.",
  breadcrumb: "Breadcrumb",
  crumbSettings: "Settings",
  crumbMigration: "ADManager Plus import",
  reviewCard: "Review",
  sampleLabel: "The checks are based on the columns ManageEngine documents for its user export.",
  step1: "1. Get your export",
  step1Body:
    "In ADManager Plus, export your users as a CSV file. No export handy? Download the sample to see the layout we read.",
  sampleDownload: "Download sample CSV",
  step2: "2. Upload it",
  dropHint: "Drop a CSV file here, or choose one. You can also use the sample straight away.",
  useSample: "Use the sample",
  step3: "3. Review",
  nothingTitle: "Nothing to review yet",
  nothingHint:
    "Upload an export or use the sample. Each column becomes a line here that says what carries over. Nothing in your directory is changed.",
  chooseFile: "Choose a CSV file",
  uploadAnother: "Upload another file",
  fileInput: "ADManager Plus CSV file",
  emptyTitle: "Check what carries over",
  emptyHint:
    "Upload a user CSV exported from ADManager Plus (up to 10 MB). activeDIQ reports on each column. Nothing in your directory is changed.",
  uploading: "Uploading and checking {file}",
  loadingReport: "Loading the report",
  checkingAccess: "Checking your access",
  summary:
    "{columns, plural, one {# column} other {# columns}} checked · nothing in your directory was changed",
  summaryWithFile:
    "{file} · {columns, plural, one {# column} other {# columns}} checked · nothing in your directory was changed",

  classExact: "Carries over",
  classChanged: "Carries over with a change",
  classManual: "You decide",
  classNotSupported: "Not supported",
  classOther: "Unknown result",
  filterGroup: "Show columns by result",

  tableCaption: "Columns in your file",
  headColumn: "Column in your file",
  headResult: "Result",
  headWhy: "Why",
  noneInClass: "No column has this result.",

  reasonSetAtCreate: "Can be set only when the user is created",
  reasonSeparateAction: "Done as a separate step, not from a file column",
  reasonByReference: "Pick it in activeDIQ instead of by name",
  reasonNaming: "Naming rules are not carried over",
  reasonUnknownColumn: "activeDIQ does not recognise this column",
  reasonNotWritable: "activeDIQ cannot write this yet",
  reasonFallback: "activeDIQ cannot carry this over as it is",

  secretTitle: "This file has a password-like column",
  secretDetail: "Nothing was stored. Remove that column from the file and upload it again.",
  headerTitle: "This does not look like an ADManager Plus user CSV",
  headerDetail: "The first row needs the column names of an ADManager Plus user export.",
  unreadableTitle: "The file could not be read",
  unreadableDetail: "Save it as a CSV file and upload it again.",
  tooLargeTitle: "The file is too large",
  tooLargeDetail: "The limit is 10 MB. Upload a smaller file.",
  conflictTitle: "The import cannot start right now",
  conflictDetail:
    "The importer may be turned off, its cleanup job may not be running, or too many imports were made recently. Try again later, or ask your activeDIQ administrator.",
  forbiddenTitle: "You cannot import files",
  forbiddenDetail: "Your role does not include the migration.import permission.",
  uploadFailedTitle: "The upload did not finish",
  uploadFailedDetail: "Check your connection and try again.",
  notFoundTitle: "This import was not found",
  notFoundDetail: "It may have been removed. Upload the file again.",
  loadFailedTitle: "The report could not be loaded",
  partialTitle:
    "Only {n, plural, one {# column is} other {# columns are}} shown: the rest of the report did not load",
  loadFailedDetail: "Check your connection and try again.",
  retry: "Try again",
  traceId: "Trace ID",
});

export const t = translator(catalogue);
