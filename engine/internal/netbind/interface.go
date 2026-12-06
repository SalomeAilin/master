package netbind

import (
	"net"
	"sync"
)

var interfaceIndices sync.Map // Configured interface names to their last kernel index.

// LookupInterface reads the current interface. Darwin can query one index
// directly, while a name lookup reads the full table. An index can be reused
// after a device disappears, so check its name before returning its flags.
func LookupInterface(name string) (*net.Interface, error) {
	if hint, ok := interfaceIndices.Load(name); ok {
		device, err := net.InterfaceByIndex(hint.(int))
		if err == nil && device.Name == name {
			return device, nil
		}
		interfaceIndices.CompareAndDelete(name, hint)
	}
	device, err := net.InterfaceByName(name)
	if err == nil {
		interfaceIndices.Store(name, device.Index)
	}
	return device, err
}
