// Package edition holds the product name and version that the installer shows
// and writes into its logs and backup metadata. Keeping them in one place means
// a version bump cannot leave half the UI claiming the previous release.
package edition

// Version is the firmware/installer release version.
const Version = "1.2.1"

// Name is the display name used in the GUI, the logs and the backup metadata.
const Name = "Clova Xiaozhi Edition v" + Version + " Universal RC6.1 LAB (kandidat uji)"
