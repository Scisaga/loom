//go:build !linux

package control

import bolt "go.etcd.io/bbolt"

func adviseReportScan(_ *bolt.DB, _ int64) {}
