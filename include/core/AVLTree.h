#pragma once

#include "core/DoublyLinkedList.h"

#include <cstddef>

// Self balancing BST with raw pointers.
// Duplicate keys share one node; the
// values live in a DoublyLinkedList.
template <typename Key, typename Value>
class AVLTree {
public:
    AVLTree() = default;
    ~AVLTree() { clear(); }

    // owns raw nodes, so no copies
    AVLTree(const AVLTree&) = delete;
    AVLTree& operator=(const AVLTree&) = delete;

    AVLTree(AVLTree&& other) noexcept { stealFrom(other); }
    AVLTree& operator=(AVLTree&& other) noexcept {
        if (this != &other) {
            clear();
            stealFrom(other);
        }
        return *this;
    }

    // O(log n) insert
    void insert(const Key& key, const Value& value) {
        root_ = insertNode(root_, key, value);
        ++valueCount_;
    }

    // all values with this key
    DoublyLinkedList<Value> search(const Key& key) const {
        DoublyLinkedList<Value> result;
        Node* cur = root_;
        while (cur != nullptr) {
            if (key < cur->key) {
                cur = cur->left;
            } else if (cur->key < key) {
                cur = cur->right;
            } else {
                result = cur->values;
                break;
            }
        }
        return result;
    }

    bool contains(const Key& key) const {
        Node* cur = root_;
        while (cur != nullptr) {
            if (key < cur->key) cur = cur->left;
            else if (cur->key < key) cur = cur->right;
            else return true;
        }
        return false;
    }

    // values in [minKey, maxKey], sorted
    DoublyLinkedList<Value> rangeQuery(const Key& minKey, const Key& maxKey) const {
        DoublyLinkedList<Value> result;
        if (maxKey < minKey) {
            return result;
        }
        rangeHelper(root_, minKey, maxKey, result);
        return result;
    }

    // whole tree sorted by key
    DoublyLinkedList<Value> getInOrder() const {
        DoublyLinkedList<Value> result;
        inOrderHelper(root_, result);
        return result;
    }

    // visit keys in order
    template <typename Func>
    void forEachKey(Func func) const { keyWalk(root_, func); }

    // top levels for a tree preview
    template <typename Func>
    void visitTop(int maxDepth, Func func) const { topWalk(root_, 0, maxDepth, func); }

    // empty tree is height 0
    int getHeight() const { return height(root_); }

    // checks BST order and AVL balance
    bool isBalanced() const {
        const Key* prev = nullptr;
        return checkNode(root_, prev) >= 0;
    }

    void clear() {
        destroy(root_);
        root_ = nullptr;
        nodeCount_ = 0;
        valueCount_ = 0;
        rotationCount_ = 0;
        llCount_ = rrCount_ = lrCount_ = rlCount_ = 0;
    }

    bool isEmpty() const { return root_ == nullptr; }
    std::size_t nodeCount() const { return nodeCount_; }
    std::size_t size() const { return valueCount_; }

    // single rotations done so far
    long long rotationCount() const { return rotationCount_; }
    long long llCases() const { return llCount_; }
    long long rrCases() const { return rrCount_; }
    long long lrCases() const { return lrCount_; }
    long long rlCases() const { return rlCount_; }

    bool minKey(Key& out) const {
        if (root_ == nullptr) return false;
        Node* cur = root_;
        while (cur->left != nullptr) cur = cur->left;
        out = cur->key;
        return true;
    }

    bool maxKey(Key& out) const {
        if (root_ == nullptr) return false;
        Node* cur = root_;
        while (cur->right != nullptr) cur = cur->right;
        out = cur->key;
        return true;
    }

private:
    struct Node {
        Key key;
        DoublyLinkedList<Value> values;
        int height;
        Node* left;
        Node* right;
        Node(const Key& k, const Value& v) : key(k), height(1), left(nullptr), right(nullptr) {
            values.pushBack(v);
        }
    };

    static int height(Node* n) { return n ? n->height : 0; }

    static int balanceFactor(Node* n) { return n ? height(n->left) - height(n->right) : 0; }

    static void updateHeight(Node* n) {
        int lh = height(n->left);
        int rh = height(n->right);
        n->height = 1 + (lh > rh ? lh : rh);
    }

    // right rotate (fixes LL)
    Node* rotateRight(Node* y) {
        Node* x = y->left;
        Node* t2 = x->right;
        x->right = y;
        y->left = t2;
        updateHeight(y);
        updateHeight(x);
        ++rotationCount_;
        return x;
    }

    // left rotate (fixes RR)
    Node* rotateLeft(Node* x) {
        Node* y = x->right;
        Node* t2 = y->left;
        y->left = x;
        x->right = t2;
        updateHeight(x);
        updateHeight(y);
        ++rotationCount_;
        return y;
    }

    Node* insertNode(Node* node, const Key& key, const Value& value) {
        if (node == nullptr) {
            ++nodeCount_;
            return new Node(key, value);
        }
        if (key < node->key) {
            node->left = insertNode(node->left, key, value);
        } else if (node->key < key) {
            node->right = insertNode(node->right, key, value);
        } else {
            // duplicate key, no shape change
            node->values.pushBack(value);
            return node;
        }

        updateHeight(node);
        int bf = balanceFactor(node);

        // LL case
        if (bf > 1 && key < node->left->key) {
            ++llCount_;
            return rotateRight(node);
        }
        // RR case
        if (bf < -1 && node->right->key < key) {
            ++rrCount_;
            return rotateLeft(node);
        }
        // LR case
        if (bf > 1 && node->left->key < key) {
            ++lrCount_;
            node->left = rotateLeft(node->left);
            return rotateRight(node);
        }
        // RL case
        if (bf < -1 && key < node->right->key) {
            ++rlCount_;
            node->right = rotateRight(node->right);
            return rotateLeft(node);
        }
        return node;
    }

    // skip subtrees outside range
    static void rangeHelper(Node* node, const Key& lo, const Key& hi, DoublyLinkedList<Value>& out) {
        if (node == nullptr) return;
        if (lo < node->key) {
            rangeHelper(node->left, lo, hi, out);
        }
        if (!(node->key < lo) && !(hi < node->key)) {
            node->values.forEach([&out](const Value& v) { out.pushBack(v); });
        }
        if (node->key < hi) {
            rangeHelper(node->right, lo, hi, out);
        }
    }

    static void inOrderHelper(Node* node, DoublyLinkedList<Value>& out) {
        if (node == nullptr) return;
        inOrderHelper(node->left, out);
        node->values.forEach([&out](const Value& v) { out.pushBack(v); });
        inOrderHelper(node->right, out);
    }

    template <typename Func>
    static void keyWalk(Node* node, Func& func) {
        if (node == nullptr) return;
        keyWalk(node->left, func);
        func(node->key, node->values.size());
        keyWalk(node->right, func);
    }

    template <typename Func>
    static void topWalk(Node* node, int depth, int maxDepth, Func& func) {
        if (node == nullptr || depth >= maxDepth) return;
        topWalk(node->right, depth + 1, maxDepth, func);
        func(node->key, depth, balanceFactor(node), node->values.size());
        topWalk(node->left, depth + 1, maxDepth, func);
    }

    // returns height, or -1 if broken
    static int checkNode(Node* node, const Key*& prev) {
        if (node == nullptr) return 0;
        int lh = checkNode(node->left, prev);
        if (lh < 0) return -1;
        if (prev != nullptr && !(*prev < node->key)) return -1;
        prev = &node->key;
        int rh = checkNode(node->right, prev);
        if (rh < 0) return -1;
        int diff = lh - rh;
        if (diff > 1 || diff < -1) return -1;
        int h = 1 + (lh > rh ? lh : rh);
        if (h != node->height) return -1;
        return h;
    }

    // post order delete
    static void destroy(Node* node) {
        if (node == nullptr) return;
        destroy(node->left);
        destroy(node->right);
        delete node;
    }

    void stealFrom(AVLTree& other) {
        root_ = other.root_;
        nodeCount_ = other.nodeCount_;
        valueCount_ = other.valueCount_;
        rotationCount_ = other.rotationCount_;
        llCount_ = other.llCount_;
        rrCount_ = other.rrCount_;
        lrCount_ = other.lrCount_;
        rlCount_ = other.rlCount_;
        other.root_ = nullptr;
        other.nodeCount_ = 0;
        other.valueCount_ = 0;
        other.rotationCount_ = 0;
        other.llCount_ = other.rrCount_ = other.lrCount_ = other.rlCount_ = 0;
    }

    Node* root_ = nullptr;
    std::size_t nodeCount_ = 0;
    std::size_t valueCount_ = 0;
    long long rotationCount_ = 0;
    long long llCount_ = 0;
    long long rrCount_ = 0;
    long long lrCount_ = 0;
    long long rlCount_ = 0;
};
