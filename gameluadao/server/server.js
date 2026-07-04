const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const path = require("path");

const roomHandler = require("./socket/roomHandler");
const playerHandler = require("./socket/playerHandler");
const gameHandler = require("./socket/gameHandler");

const app = express();
const server = http.createServer(app);
const io = new Server(server);

app.use(express.static(__dirname));
app.use(express.static(path.join(__dirname, "../client")));

const rooms = {};

io.on("connection", (socket) => {
  roomHandler(io, socket, rooms);
  playerHandler(io, socket, rooms);
  gameHandler(io, socket, rooms);
});
const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  console.log(`http://localhost:${PORT}`);
});
