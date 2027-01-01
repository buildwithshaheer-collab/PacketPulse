#pragma once

#include <cstddef>
#include <stdexcept>
#include <utility>

// Doubly linked list with raw pointers.
// Used as the packet capture buffer.
// Node addresses never move, so other
// structures can keep pointers to data.
template <typename T>
class DoublyLinkedList {
public:
    struct Node {
        T data;
        Node* prev;
        Node* next;
        explicit Node(const T& value) : data(value), prev(nullptr), next(nullptr) {}
        explicit Node(T&& value) : data(std::move(value)), prev(nullptr), next(nullptr) {}
    };

    // bidirectional iterator
    class Iterator {
    public:
        Iterator(Node* node, const DoublyLinkedList* owner) : node_(node), owner_(owner) {}
        T& operator*() const { return node_->data; }
        T* operator->() const { return &node_->data; }
        Iterator& operator++() { node_ = node_->next; return *this; }
        Iterator& operator--() {
            // end() steps back to tail
            node_ = node_ ? node_->prev : owner_->tail_;
            return *this;
        }
        bool operator==(const Iterator& other) const { return node_ == other.node_; }
        bool operator!=(const Iterator& other) const { return node_ != other.node_; }
        Node* node() const { return node_; }
    private:
        Node* node_;
        const DoublyLinkedList* owner_;
    };

    DoublyLinkedList() : head_(nullptr), tail_(nullptr), size_(0) {}

    ~DoublyLinkedList() { clear(); }

    // deep copy
    DoublyLinkedList(const DoublyLinkedList& other) : head_(nullptr), tail_(nullptr), size_(0) {
        for (Node* cur = other.head_; cur != nullptr; cur = cur->next) {
            pushBack(cur->data);
        }
    }

    // steal nodes
    DoublyLinkedList(DoublyLinkedList&& other) noexcept
        : head_(other.head_), tail_(other.tail_), size_(other.size_) {
        other.head_ = nullptr;
        other.tail_ = nullptr;
        other.size_ = 0;
    }

    // copy and swap
    DoublyLinkedList& operator=(const DoublyLinkedList& other) {
        if (this != &other) {
            DoublyLinkedList temp(other);
            swap(temp);
        }
        return *this;
    }

    DoublyLinkedList& operator=(DoublyLinkedList&& other) noexcept {
        if (this != &other) {
            clear();
            head_ = other.head_;
            tail_ = other.tail_;
            size_ = other.size_;
            other.head_ = nullptr;
            other.tail_ = nullptr;
            other.size_ = 0;
        }
        return *this;
    }

    void swap(DoublyLinkedList& other) noexcept {
        std::swap(head_, other.head_);
        std::swap(tail_, other.tail_);
        std::swap(size_, other.size_);
    }

    // add at end
    Node* pushBack(const T& value) { return linkBack(new Node(value)); }
    Node* pushBack(T&& value) { return linkBack(new Node(std::move(value))); }

    // add at start
    Node* pushFront(const T& value) { return linkFront(new Node(value)); }
    Node* pushFront(T&& value) { return linkFront(new Node(std::move(value))); }

    // remove first, return copy
    T popFront() {
        if (head_ == nullptr) {
            throw std::out_of_range("popFront on empty list");
        }
        Node* old = head_;
        T value = std::move(old->data);
        head_ = old->next;
        if (head_ != nullptr) {
            head_->prev = nullptr;
        } else {
            tail_ = nullptr;
        }
        delete old;
        --size_;
        return value;
    }

    // remove last, return copy
    T popBack() {
        if (tail_ == nullptr) {
            throw std::out_of_range("popBack on empty list");
        }
        Node* old = tail_;
        T value = std::move(old->data);
        tail_ = old->prev;
        if (tail_ != nullptr) {
            tail_->next = nullptr;
        } else {
            head_ = nullptr;
        }
        delete old;
        --size_;
        return value;
    }

    // unlink any node in O(1)
    void remove(Node* node) {
        if (node == nullptr) {
            return;
        }
        if (node->prev != nullptr) {
            node->prev->next = node->next;
        } else {
            head_ = node->next;
        }
        if (node->next != nullptr) {
            node->next->prev = node->prev;
        } else {
            tail_ = node->prev;
        }
        delete node;
        --size_;
    }

    // free every node
    void clear() {
        Node* cur = head_;
        while (cur != nullptr) {
            Node* next = cur->next;
            delete cur;
            cur = next;
        }
        head_ = nullptr;
        tail_ = nullptr;
        size_ = 0;
    }

    std::size_t size() const { return size_; }
    bool isEmpty() const { return size_ == 0; }

    T& front() {
        if (head_ == nullptr) throw std::out_of_range("front on empty list");
        return head_->data;
    }
    const T& front() const {
        if (head_ == nullptr) throw std::out_of_range("front on empty list");
        return head_->data;
    }
    T& back() {
        if (tail_ == nullptr) throw std::out_of_range("back on empty list");
        return tail_->data;
    }
    const T& back() const {
        if (tail_ == nullptr) throw std::out_of_range("back on empty list");
        return tail_->data;
    }

    Node* head() const { return head_; }
    Node* tail() const { return tail_; }

    // forward iteration
    Iterator begin() const { return Iterator(head_, this); }
    Iterator end() const { return Iterator(nullptr, this); }

    // walk head to tail
    template <typename Func>
    void forEach(Func func) const {
        for (Node* cur = head_; cur != nullptr; cur = cur->next) {
            func(cur->data);
        }
    }

    // walk tail to head
    template <typename Func>
    void forEachReverse(Func func) const {
        for (Node* cur = tail_; cur != nullptr; cur = cur->prev) {
            func(cur->data);
        }
    }

private:
    Node* linkBack(Node* node) {
        node->prev = tail_;
        if (tail_ != nullptr) {
            tail_->next = node;
        } else {
            head_ = node;
        }
        tail_ = node;
        ++size_;
        return node;
    }

    Node* linkFront(Node* node) {
        node->next = head_;
        if (head_ != nullptr) {
            head_->prev = node;
        } else {
            tail_ = node;
        }
        head_ = node;
        ++size_;
        return node;
    }

    Node* head_;
    Node* tail_;
    std::size_t size_;
};
