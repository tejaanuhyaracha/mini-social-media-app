const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
const PORT = 3000;
const JWT_SECRET = 'your_super_secret_key_here';

// Middleware
app.use(express.json());
app.use(cors());

// Initialize SQLite Database
const db = new sqlite3.Database('./socialmedia.db', (err) => {
    if (err) console.error(err.message);
    console.log('Connected to the SQLite database.');
});

// Create Database Tables
db.serialize(() => {
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS posts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        content TEXT,
        username TEXT,
        FOREIGN KEY(user_id) REFERENCES users(id)
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        post_id INTEGER,
        username TEXT,
        content TEXT,
        FOREIGN KEY(post_id) REFERENCES posts(id)
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS likes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        post_id INTEGER,
        user_id INTEGER,
        UNIQUE(post_id, user_id)
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS follows (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        follower_id INTEGER,
        following_id INTEGER,
        UNIQUE(follower_id, following_id),
        FOREIGN KEY(follower_id) REFERENCES users(id),
        FOREIGN KEY(following_id) REFERENCES users(id)
    )`);
});

// Middleware to Authenticate JWT Tokens
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Access token missing' });

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: 'Invalid token' });
        req.user = user;
        next();
    });
}

// --- AUTH ROUTES ---

// Register New User
app.post('/api/register', async (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).json({ error: 'Fields cannot be empty' });

    const hashedPassword = await bcrypt.hash(password, 10);
    const sql = `INSERT INTO users (username, password) VALUES (?, ?)`;

    db.run(sql, [username, hashedPassword], function(err) {
        if (err) return res.status(400).json({ error: 'Username already exists' });
        res.json({ message: 'User registered successfully!' });
    });
});

// Login User
app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
    const sql = `SELECT * FROM users WHERE username = ?`;

    db.get(sql, [username], async (err, user) => {
        if (err || !user) return res.status(400).json({ error: 'User not found' });

        const validPassword = await bcrypt.compare(password, user.password);
        if (!validPassword) return res.status(400).json({ error: 'Invalid password' });

        const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '2h' });
        res.json({ token, username: user.username });
    });
});

// --- FEED & POST ROUTES ---

// Get All Posts (with aggregated likes count and comments)
app.get('/api/posts', (req, res) => {
    const sql = `
        SELECT posts.*, 
        (SELECT COUNT(*) FROM likes WHERE likes.post_id = posts.id) as likesCount
        FROM posts ORDER BY posts.id DESC`;

    db.all(sql, [], (err, posts) => {
        if (err) return res.status(500).json({ error: err.message });

        db.all(`SELECT * FROM comments`, [], (err, comments) => {
            if (err) return res.status(500).json({ error: err.message });
            
            const combined = posts.map(post => ({
                ...post,
                comments: comments.filter(c => c.post_id === post.id)
            }));
            res.json(combined);
        });
    });
});

// Create a New Post
app.post('/api/posts', authenticateToken, (req, res) => {
    const { content } = req.body;
    if (!content) return res.status(400).json({ error: 'Post content cannot be empty' });

    const sql = `INSERT INTO posts (user_id, username, content) VALUES (?, ?, ?)`;

    db.run(sql, [req.user.id, req.user.username, content], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ id: this.lastID, username: req.user.username, content, likesCount: 0, comments: [] });
    });
});

// Like or Unlike a Post
app.post('/api/posts/:id/like', authenticateToken, (req, res) => {
    const postId = req.params.id;
    const sql = `INSERT INTO likes (post_id, user_id) VALUES (?, ?)`;

    db.run(sql, [postId, req.user.id], function(err) {
        if (err) {
            // Unique restriction failed -> User already liked it -> Unlike the post instead
            db.run(`DELETE FROM likes WHERE post_id = ? AND user_id = ?`, [postId, req.user.id]);
            return res.json({ message: 'Post unliked' });
        }
        res.json({ message: 'Post liked' });
    });
});

// Add a Comment on a Post
app.post('/api/posts/:id/comment', authenticateToken, (req, res) => {
    const postId = req.params.id;
    const { content } = req.body;
    if (!content) return res.status(400).json({ error: 'Comment cannot be empty' });

    const sql = `INSERT INTO comments (post_id, username, content) VALUES (?, ?, ?)`;

    db.run(sql, [postId, req.user.username, content], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ id: this.lastID, post_id: postId, username: req.user.username, content });
    });
});
// --- PROFILE & FOLLOW ROUTES ---
app.get('/api/users/:username', (req, res) => {
    const targetUsername = req.params.username;
    db.get(`SELECT id, username FROM users WHERE username = ?`, [targetUsername], (err, targetUser) => {
        if (err || !targetUser) return res.status(404).json({ error: 'User not found' });
        db.get(`SELECT COUNT(*) as count FROM follows WHERE following_id = ?`, [targetUser.id], (err, followersData) => {
            db.get(`SELECT COUNT(*) as count FROM follows WHERE follower_id = ?`, [targetUser.id], (err, followingData) => {
                const postsSql = `SELECT posts.*, (SELECT COUNT(*) FROM likes WHERE likes.post_id = posts.id) as likesCount FROM posts WHERE posts.user_id = ? ORDER BY posts.id DESC`;
                db.all(postsSql, [targetUser.id], (err, posts) => {
                    db.all(`SELECT * FROM comments`, [], (err, comments) => {
                        const userPosts = posts.map(post => ({ ...post, comments: comments.filter(c => c.post_id === post.id) }));
                        res.json({ profile: { username: targetUser.username, followers: followersData.count, following: followingData.count }, posts: userPosts });
                    });
                });
            });
        });
    });
});

// Follow / Unfollow a user
app.post('/api/users/:username/follow', authenticateToken, (req, res) => {
    const targetUsername = req.params.username;

    if (req.user.username === targetUsername) {
        return res.status(400).json({ error: "You cannot follow yourself" });
    }

    db.get(`SELECT id FROM users WHERE username = ?`, [targetUsername], (err, targetUser) => {
        if (err || !targetUser) return res.status(444).json({ error: 'User not found' });

        const sql = `INSERT INTO follows (follower_id, following_id) VALUES (?, ?)`;
        db.run(sql, [req.user.id, targetUser.id], function(err) {
            if (err) {
                // Already following -> Unfollow them instead
                db.run(`DELETE FROM follows WHERE follower_id = ? AND following_id = ?`, [req.user.id, targetUser.id]);
                return res.json({ message: 'Unfollowed user' });
            }
            res.json({ message: 'Followed user' });
        });
    });
});

// Check if current user is following target user
app.get('/api/users/:username/is-following', authenticateToken, (req, res) => {
    const targetUsername = req.params.username;

    db.get(`SELECT id FROM users WHERE username = ?`, [targetUsername], (err, targetUser) => {
        if (err || !targetUser) return res.json({ isFollowing: false });

        db.get(`SELECT * FROM follows WHERE follower_id = ? AND following_id = ?`, [req.user.id, targetUser.id], (err, row) => {
            res.json({ isFollowing: !!row });
        });
    });
});

// Start Server
app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));