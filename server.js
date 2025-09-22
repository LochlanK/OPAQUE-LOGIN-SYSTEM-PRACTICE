require('dotenv').config();
const express = require('express');
const app = express();
const bodyParser = require('body-parser');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const mysql = require('mysql2/promise');
const opaque = require('@cloudflare/opaque-ts');

app.set('view-engine', 'ejs');

app.use(express.urlencoded({extended: false}));
app.use(bodyParser.json());

// MySQL connection pool
const pool = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASS,
  database: process.env.DB_NAME
});

// JWT helpers
const generateAccessToken = (userId) =>
  jwt.sign({ userId }, process.env.JWT_SECRET, { expiresIn: '15m' });

const generateRefreshToken = () =>
  crypto.randomBytes(64).toString('hex');

//Have to use the trailing slash as it'll have to be deployed on Namecheap Shared Hosting for the interactive example.
//Routes without the trailing slash will be rerouted or have sporadic failures to route properly, this I've learnt from experience.
//To summise briefly why, it's to do with litespeed, apache, reverse proxies and configurations that are set for security purposes on shared hosting at Namecheap
//The solution is either use trailing slash or wait for specifically 308 redirects to be applied to your routes via support ticket/s.

app.get('/login/',(req,res)=>{

});

app.post('/login/', async(req,res)=>{
    const { username, authenticationRequest, deviceInfo } = req.body;
    const conn = await pool.getConnection();
    const [rows] = await conn.execute('SELECT id, opaque_verifier FROM users WHERE username=?', [username]);
    if (!rows.length) return res.status(400).json({ error: 'User not found' });
    const server = new opaque.Server();
    server.loadVerifier(rows[0].opaque_verifier);
    const authenticationResponse = server.finishAuthentication(authenticationRequest);

    // Generate tokens
    const accessToken = generateAccessToken(rows[0].id);
    const refreshToken = generateRefreshToken();

    const expires = new Date(Date.now() + 30*24*60*60*1000); // 30 days
    await conn.execute(
        'INSERT INTO refresh_tokens (user_id, token, device_info, expires) VALUES (?, ?, ?, ?)',
        [rows[0].id, refreshToken, deviceInfo || 'unknown', expires]
    );
    conn.release();
    res.json({ accessToken, refreshToken });
});

app.post('/refresh/', async (req, res) => {
    const { refreshToken } = req.body;

    const conn = await pool.getConnection();
    const [rows] = await conn.execute(
        'SELECT user_id, expires FROM refresh_tokens WHERE token=?',
        [refreshToken]
    );
    if (!rows.length) return res.status(401).json({ error: 'Invalid token' });

    if (new Date(rows[0].expires) < new Date()) {
    return res.status(401).json({ error: 'Token expired' });
    }

    const accessToken = generateAccessToken(rows[0].user_id);
    conn.release();
    res.json({ accessToken });
});

app.get('/register/', (req,res) =>{

});

app.post('/register/', async(req, res) =>{
    const { username, registrationRequest } = req.body;
    const server = new opaque.Server();
    const registrationResponse = server.finishRegistration(registrationRequest);
    const opaqueVerifier = registrationResponse.toBytes();
    const conn = await pool.getConnection();
    //TODO: double check username sanitisation from front end, email address format and return an error if malformatted. else begin to input into database.
    // I know using ? in preformatted sql statements already provides some protection, but I like to be safe even if it's slightly redundant.
    await conn.execute('INSERT INTO users (username, opaque_verifier) VALUES (?, ?)', [
        username,
        opaqueVerifier
    ]);
    conn.release();
    res.json({ registrationResponse: registrationResponse.toBytes() });
});


app.get('/',(req,res)=>{
    res.render('index.ejs',{name: 'Blarney'});
});


app.listen(3000);