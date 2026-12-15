# M2a-F3 S7 (A11): a production build, the Samba lab, and one admin adding a directory from nothing.
# Included by lab/lab.mk. Holds the lab for its own run (lab/bin/lab-for-run.sh), like fitness-p3.
# Run under the Docker lock. Needs `make playwright-install` once.
.PHONY: lab-test-prod-add-directory

lab-test-prod-add-directory: export LAB_TIER := small
lab-test-prod-add-directory: ## A production build adds, verifies, activates and reads a directory on the Samba lab (M2a-F3 S7)
	@set -e; . $(LAB_DIR)/bin/lab-for-run.sh; lab_for_run $(LAB_PROJECT); \
	( $(LAB_BOOT) ); \
	$(LAB_DIR)/prod-add-directory.sh
