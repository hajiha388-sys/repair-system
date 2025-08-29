const express = require('express');
const cors = require('cors');
const mysql = require('mysql2/promise');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const path = require('path');
require('dotenv').config();

// New: Socket.IO setup for real-time notifications
const http = require('http');
const { Server } = require('socket.io');

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
    cors: {
        origin: "http://localhost:3000",
        methods: ["GET", "POST", "PUT", "DELETE"]
    }
});

// Middleware
app.use(cors());
app.use(express.json());
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// Database Connection
const pool = mysql.createPool({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_DATABASE,
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});

// JWT Authentication Middleware
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (token == null) return res.sendStatus(401);

    jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
        if (err) return res.sendStatus(403);
        req.user = user;
        next();
    });
};

// Role Authorization Middleware
const authorizeRole = (roles) => {
    return (req, res, next) => {
        if (!roles.includes(req.user.role)) {
            return res.status(403).json({ message: 'Forbidden' });
        }
        next();
    };
};

// Logging Function
const logAction = async (userId, repairId, action) => {
    try {
        await pool.execute(
            'INSERT INTO logfile (user_id, repair_id, action) VALUES (?, ?, ?)',
            [userId, repairId, action]
        );
    } catch (error) {
        console.error('Error logging action:', error);
    }
};

// Multer for file uploads
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, 'uploads/');
    },
    filename: (req, file, cb) => {
        cb(null, file.fieldname + '-' + Date.now() + path.extname(file.originalname));
    }
});
const upload = multer({ storage: storage });

// API Endpoints

// Authentication
app.post('/api/auth/register', async (req, res) => {
    const { username, email, password } = req.body;
    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        await pool.execute('INSERT INTO users (username, email, password) VALUES (?, ?, ?)', [username, email, hashedPassword]);
        res.status(201).json({ message: 'User registered successfully!' });
    } catch (error) {
        console.error('Registration error:', error);
        res.status(500).json({ message: 'Internal Server Error' });
    }
});

app.post('/api/auth/login', async (req, res) => {
    const { username, password } = req.body;
    try {
        const [rows] = await pool.execute('SELECT * FROM users WHERE username = ?', [username]);
        const user = rows[0];
        if (!user || !await bcrypt.compare(password, user.password)) {
            return res.status(401).json({ message: 'Invalid username or password' });
        }
        const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, process.env.JWT_SECRET, { expiresIn: '1h' });
        res.status(200).json({ token, user: { id: user.id, username: user.username, role: user.role } });
    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ message: 'Internal Server Error' });
    }
});

// User Management (Admin only)
app.get('/api/users', authenticateToken, authorizeRole(['admin']), async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT id, username, email, role FROM users');
        res.status(200).json(rows);
    } catch (error) {
        console.error('Error fetching users:', error);
        res.status(500).json({ message: 'Internal Server Error' });
    }
});

app.put('/api/users/:id', authenticateToken, authorizeRole(['admin']), async (req, res) => {
    const { id } = req.params;
    const { role } = req.body;
    try {
        await pool.execute('UPDATE users SET role = ? WHERE id = ?', [role, id]);
        res.status(200).json({ message: 'User role updated successfully!' });
    } catch (error) {
        console.error('Error updating user role:', error);
        res.status(500).json({ message: 'Internal Server Error' });
    }
});

app.delete('/api/users/:id', authenticateToken, authorizeRole(['admin']), async (req, res) => {
    const { id } = req.params;
    try {
        await pool.execute('DELETE FROM users WHERE id = ?', [id]);
        res.status(200).json({ message: 'User deleted successfully!' });
    } catch (error) {
        console.error('Error deleting user:', error);
        res.status(500).json({ message: 'Internal Server Error' });
    }
});

// Device Management
app.get('/api/devices', authenticateToken, async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT * FROM devices');
        res.status(200).json(rows);
    } catch (error) {
        console.error('Error fetching devices:', error);
        res.status(500).json({ message: 'Internal Server Error' });
    }
});

app.post('/api/devices', authenticateToken, authorizeRole(['admin']), async (req, res) => {
    const { name, serial_number, location } = req.body;
    if (!name || !serial_number || !location) {
        return res.status(400).json({ message: 'Name, Serial Number, and Location are required.' });
    }
    try {
        await pool.execute('INSERT INTO devices (name, serial_number, location) VALUES (?, ?, ?)', [name, serial_number, location]);
        res.status(201).json({ message: 'Device created successfully!' });
    } catch (error) {
        console.error('Error creating device:', error);
        if (error.code === 'ER_DUP_ENTRY') {
            return res.status(409).json({ message: 'Serial number already exists.' });
        }
        res.status(500).json({ message: 'Internal Server Error' });
    }
});

app.delete('/api/devices/:id', authenticateToken, authorizeRole(['admin']), async (req, res) => {
    const { id } = req.params;
    try {
        await pool.execute('DELETE FROM devices WHERE device_id = ?', [id]);
        res.status(200).json({ message: 'Device deleted successfully!' });
    } catch (error) {
        console.error('Error deleting device:', error);
        res.status(500).json({ message: 'Internal Server Error' });
    }
});

// File Upload
app.post('/api/upload', authenticateToken, upload.array('images', 10), (req, res) => {
    try {
        if (!req.files || req.files.length === 0) {
            return res.status(400).json({ message: 'No files uploaded.' });
        }
        const urls = req.files.map(file => `/uploads/${file.filename}`);
        res.status(200).json({ urls });
    } catch (error) {
        console.error('Error uploading files:', error);
        res.status(500).json({ message: 'Internal Server Error' });
    }
});

// Repair Management
app.post('/api/repairs', authenticateToken, async (req, res) => {
    const { reporter_id, device_id, title, description, imageUrls } = req.body;
    try {
        const [result] = await pool.execute(
            'INSERT INTO repairs (reporter_id, device_id, title, description) VALUES (?, ?, ?, ?)',
            [reporter_id, device_id, title, description]
        );
        const repairId = result.insertId;

        if (imageUrls && imageUrls.length > 0) {
            const imagePromises = imageUrls.map(url =>
                pool.execute('INSERT INTO images (repair_id, url) VALUES (?, ?)', [repairId, url])
            );
            await Promise.all(imagePromises);
        }

        await logAction(req.user.id, repairId, 'created_repair');
        res.status(201).json({ message: 'Repair request submitted successfully!', repairId });
    } catch (error) {
        console.error('Error submitting repair request:', error);
        res.status(500).json({ message: 'Internal Server Error' });
    }
});

app.get('/api/repairs', authenticateToken, async (req, res) => {
    const { status, search } = req.query;
    let sql = `
        SELECT r.*, d.name AS device_name, d.serial_number, d.location
        FROM repairs r
        LEFT JOIN devices d ON r.device_id = d.device_id
    `;
    const params = [];
    let whereClause = [];

    if (status) {
        whereClause.push('r.status = ?');
        params.push(status);
    }
    if (search) {
        whereClause.push('(r.title LIKE ? OR r.description LIKE ? OR d.name LIKE ? OR d.serial_number LIKE ?)');
        params.push(`%${search}%`);
        params.push(`%${search}%`);
        params.push(`%${search}%`);
        params.push(`%${search}%`);
    }

    if (whereClause.length > 0) {
        sql += ' WHERE ' + whereClause.join(' AND ');
    }
    sql += ' ORDER BY r.created_at DESC';

    try {
        const [rows] = await pool.execute(sql, params);
        res.status(200).json(rows);
    } catch (error) {
        console.error('Error fetching repair requests:', error);
        res.status(500).json({ message: 'Internal Server Error' });
    }
});

app.get('/api/repairs/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    try {
        const [repairs] = await pool.execute(`
            SELECT r.*, d.name AS device_name, d.serial_number, d.location
            FROM repairs r
            LEFT JOIN devices d ON r.device_id = d.device_id
            WHERE r.repair_id = ?`,
            [id]
        );
        if (repairs.length === 0) {
            return res.status(404).json({ message: 'Repair ticket not found.' });
        }
        const [images] = await pool.execute('SELECT url FROM images WHERE repair_id = ?', [id]);
        const repair = repairs[0];
        repair.images = images.map(img => img.url);
        res.status(200).json(repair);
    } catch (error) {
        console.error('Error fetching repair details:', error);
        res.status(500).json({ message: 'Internal Server Error' });
    }
});

app.put('/api/repairs/:id', authenticateToken, authorizeRole(['technician', 'admin']), async (req, res) => {
    const { id } = req.params;
    const { status } = req.body;
    try {
        const [result] = await pool.execute(
            'UPDATE repairs SET status = ? WHERE repair_id = ?',
            [status, id]
        );
        if (result.affectedRows === 0) {
            return res.status(404).json({ message: 'Repair ticket not found.' });
        }
        await logAction(req.user.id, id, `updated_status_to_${status}`);

        // Real-time notification via Socket.IO
        io.emit('status_update', { repairId: id, newStatus: status });

        res.status(200).json({ message: 'Status updated successfully.' });
    } catch (error) {
        console.error('Error updating status:', error);
        res.status(500).json({ message: 'Internal Server Error' });
    }
});

app.delete('/api/repairs/:id', authenticateToken, authorizeRole(['admin']), async (req, res) => {
    const { id } = req.params;
    try {
        await pool.execute('DELETE FROM repairs WHERE repair_id = ?', [id]);
        await logAction(req.user.id, id, 'deleted_repair');
        res.status(200).json({ message: 'Repair ticket deleted successfully.' });
    } catch (error) {
        console.error('Error deleting repair ticket:', error);
        res.status(500).json({ message: 'Internal Server Error' });
    }
});

// Logfile API
app.get('/api/logfile', authenticateToken, authorizeRole(['admin']), async (req, res) => {
    try {
        const [rows] = await pool.execute(`
            SELECT l.log_id, u.username, l.repair_id, l.action, l.timestamp
            FROM logfile l
            JOIN users u ON l.user_id = u.id
            ORDER BY l.timestamp DESC
        `);
        res.status(200).json(rows);
    } catch (error) {
        console.error('Error fetching logfile:', error);
        res.status(500).json({ message: 'Internal Server Error' });
    }
});

// Report API
app.get('/api/report', authenticateToken, authorizeRole(['admin']), async (req, res) => {
    try {
        const [rows] = await pool.execute(`
            SELECT
                status,
                COUNT(*) AS total_repairs,
                COUNT(CASE WHEN status = 'completed' THEN 1 END) AS completed_repairs
            FROM repairs
            GROUP BY status
        `);
        res.status(200).json(rows);
    } catch (error) {
        console.error('Error generating report:', error);
        res.status(500).json({ message: 'Internal Server Error' });
    }
});


app.get('/api/report/monthly', authenticateToken, authorizeRole(['admin']), async (req, res) => {
    try {
        const [rows] = await pool.execute(`
            SELECT
                DATE_FORMAT(created_at, '%Y-%m') AS month,
                COUNT(*) AS total_repairs,
                SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed_repairs
            FROM repairs
            GROUP BY month
            ORDER BY month ASC;
        `);
        res.status(200).json(rows);
    } catch (error) {
        console.error('Error generating monthly report:', error);
        res.status(500).json({ message: 'Internal Server Error' });
    }
});

// Server listener
const PORT = process.env.PORT || 5000;
server.listen(PORT, () => {
    console.log(`Server is running on port ${PORT}`);
});