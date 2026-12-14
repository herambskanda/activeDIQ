# Sample ADManager Plus user CSV (made-up data)

`users.csv` is not an export from any product or customer. Its headers come only from ManageEngine's public
help pages; every value is invented. B = https://www.manageengine.com/products/ad-manager/help

| Columns | Source |
| --- | --- |
| givenName, sn, samAccountName, memberOf, telephoneNumber, department, profilePath, homeDirectory, homeDrive, managedby | B/csv-import-management/sample-csv-user-creation.csv |
| name, userWorkstations | B/user_management/UserlistMemberof.csv |
| description, physicalDeliveryOfficeName, accountExpires, homePhone, mobile, company | B/csv-import-management/users.csv (user modification) |
| OUName, templateName, userAccountControl, displayname | B/csv-import-management/active-directory-create-user-csv.html (read from a page summary, not a sample file) |

No column is unsourced. The documented creation samples also have a `password` column; it is left out here
because the upload refuses any file that has one. The mix of columns from several samples in one file is
ours: no documented sample has exactly this header [UNVERIFIED that ADMP accepts it as written].
