package hearthsidebackup

import "strings"

const (
	maxArchivePathDepth      = 128
	maxArchivePathIndexNodes = 1_000_000
)

type pathNode struct {
	children      map[string]*pathNode
	seen          bool
	directory     bool
	hasDescendant bool
}

type pathIndex struct {
	root  pathNode
	nodes int
}

func newPathIndex() *pathIndex { return &pathIndex{} }

func (index *pathIndex) add(name string, directory bool) bool {
	if index == nil {
		return false
	}
	parts := strings.Split(name, "/")
	if len(parts) == 0 || len(parts) > maxArchivePathDepth {
		return false
	}
	node := &index.root
	ancestors := make([]*pathNode, 0, len(parts))
	for i, part := range parts {
		if i > 0 && node.seen && !node.directory {
			return false
		}
		if node.children == nil {
			node.children = make(map[string]*pathNode)
		}
		child := node.children[part]
		if child == nil {
			if index.nodes >= maxArchivePathIndexNodes {
				return false
			}
			child = &pathNode{}
			node.children[part] = child
			index.nodes++
		}
		if i == len(parts)-1 {
			if child.seen || (!directory && child.hasDescendant) {
				return false
			}
			child.seen = true
			child.directory = directory
			ancestors = append(ancestors, node)
			for _, ancestor := range ancestors {
				ancestor.hasDescendant = true
			}
			return true
		}
		ancestors = append(ancestors, node)
		node = child
	}
	return false
}

func (index *pathIndex) isDirectory(name string) bool {
	if index == nil {
		return false
	}
	node := &index.root
	for _, part := range strings.Split(name, "/") {
		node = node.children[part]
		if node == nil {
			return false
		}
	}
	return node.seen && node.directory
}

func (index *pathIndex) validLayout() bool {
	if index == nil {
		return false
	}
	return validPathNode(&index.root, true)
}

func validPathNode(node *pathNode, root bool) bool {
	if node == nil {
		return false
	}
	if !root && node.hasDescendant && (!node.seen || !node.directory) {
		return false
	}
	for _, child := range node.children {
		if !validPathNode(child, false) {
			return false
		}
	}
	return true
}
